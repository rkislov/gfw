package traffic

import (
	"context"
	"database/sql"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"sync"
)

// Optional immutable RowBinary segments. SQLite FULL remains the commit
// record and the only FIFO, including mixed rule, NAT, VPP and packet rows.
// No reference becomes visible before data and directory are both synced.
// Keep capacity checks constant-time during long outages. Install the
// triggers before rebuilding the total for existing or downgraded spools.
// Charge at least one 4 KiB block per segment, including small worker frames.
const fileSchema = `
 CREATE TABLE IF NOT EXISTS packet_files(tail INTEGER PRIMARY KEY, size INTEGER NOT NULL);
 CREATE TABLE IF NOT EXISTS packet_workers(tail INTEGER PRIMARY KEY,worker INTEGER NOT NULL CHECK(worker BETWEEN 0 AND 32), rows INTEGER NOT NULL,bytes INTEGER NOT NULL);
 CREATE TABLE IF NOT EXISTS worker_depth(worker INTEGER PRIMARY KEY, rows INTEGER NOT NULL, bytes INTEGER NOT NULL);
 CREATE TRIGGER IF NOT EXISTS worker_add AFTER INSERT ON packet_workers BEGIN
  INSERT INTO worker_depth VALUES(NEW.worker,NEW.rows,NEW.bytes)
  ON CONFLICT(worker) DO UPDATE SET rows=rows+NEW.rows,bytes=bytes+NEW.bytes;
 END;
 CREATE TRIGGER IF NOT EXISTS worker_drop AFTER DELETE ON packet_files BEGIN
  UPDATE worker_depth SET rows=rows-(SELECT rows FROM packet_workers WHERE tail=OLD.tail),
   bytes=bytes-(SELECT bytes FROM packet_workers WHERE tail=OLD.tail)
   WHERE worker=(SELECT worker FROM packet_workers WHERE tail=OLD.tail);
  DELETE FROM packet_workers WHERE tail=OLD.tail;
 END;
 CREATE TABLE IF NOT EXISTS packet_allocation(id INTEGER PRIMARY KEY CHECK(id=1), bytes INTEGER NOT NULL CHECK(bytes>=0));
 CREATE TRIGGER IF NOT EXISTS packet_alloc_add AFTER INSERT ON packet_files BEGIN
  UPDATE packet_allocation SET bytes=bytes+((NEW.size+4095)/4096)*4096 WHERE id=1;
 END;
 CREATE TRIGGER IF NOT EXISTS packet_alloc_drop AFTER DELETE ON packet_files BEGIN
  UPDATE packet_allocation SET bytes=bytes-((OLD.size+4095)/4096)*4096 WHERE id=1;
 END;
 CREATE TRIGGER IF NOT EXISTS packet_alloc_resize AFTER UPDATE OF size ON packet_files BEGIN
  UPDATE packet_allocation SET bytes=bytes+(((NEW.size+4095)/4096)-((OLD.size+4095)/4096))*4096 WHERE id=1;
 END;
 INSERT OR REPLACE INTO packet_allocation SELECT 1,COALESCE(sum(((size+4095)/4096)*4096),0) FROM packet_files;
`
const fileBytes = "(SELECT bytes FROM packet_allocation WHERE id=1)"

func segmentCharge(size int64) int64 { return (size + 4095) &^ 4095 }

var stagedName = regexp.MustCompile("^gfw-stage-[0-9]+$")
var segmentName = regexp.MustCompile("^packet-[0-9]{20}\\.wal$")

func segmentPath(dir string, tail int64) string {
	return filepath.Join(dir, fmt.Sprintf("packet-%020d.wal", tail))
}

func (c *Collector) initFiles(dir string) error {
	c.walDir = dir
	c.workerWAL = os.Getenv("GFW_PACKET_WAL") == "workers"
	c.segmented = c.workerWAL || os.Getenv("GFW_PACKET_WAL") == "segments"
	// Serialize orphan collection with publication across processes.
	tx, err := c.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err = tx.Exec("UPDATE packet_files SET size=size WHERE 0"); err != nil {
		return err
	}
	files, err := os.ReadDir(dir)
	if err != nil {
		return err
	}
	rows, err := tx.Query("SELECT tail,size FROM packet_files")
	if err != nil {
		return err
	}
	defer rows.Close()
	keep := map[string]bool{}
	for rows.Next() {
		var tail, size int64
		if err = rows.Scan(&tail, &size); err != nil {
			return err
		}
		path := segmentPath(dir, tail)
		info, err := os.Lstat(path)
		if err != nil || !info.Mode().IsRegular() || info.Size() != size {
			return fmt.Errorf("incomplete audit WAL at %d", tail)
		}
		keep[filepath.Base(path)] = true
	}
	if err = rows.Err(); err != nil {
		return err
	}
	// A crash before publishing a transaction or after an ACK leaves an orphan.
	for _, f := range files {
		if f.Type().IsRegular() && (segmentName.MatchString(f.Name()) || stagedName.MatchString(f.Name())) && !keep[f.Name()] {
			if err = os.Remove(filepath.Join(dir, f.Name())); err != nil {
				return err
			}
		}
	}
	return nil
}

// Only retire a failed publication while holding the SQLite writer lock.
// An ambiguous COMMIT may already have published this file.
func (c *Collector) discardOrphan(tail int64) {
	tx, err := c.db.Begin()
	if err != nil {
		return
	}
	defer tx.Rollback()
	if _, err = tx.Exec("UPDATE packet_files SET size=size WHERE 0"); err != nil {
		return
	}
	var count int
	if tx.QueryRow("SELECT count(*) FROM packet_files WHERE tail=?", tail).Scan(&count) == nil && count == 0 {
		os.Remove(segmentPath(c.walDir, tail))
	}
}

func (c *Collector) preparePacket(ctx context.Context, blocks []walBlock) (string, error) {
	var size int64
	for _, b := range blocks {
		size += int64(len(b.data))
	}
	var fits bool
	if err := c.reader.QueryRowContext(ctx, fitsWorkers, segmentCharge(size), c.journalAllowance()).Scan(&fits); err != nil {
		return "", err
	}
	if !fits {
		return "", errDiskLimit
	}
	f, err := os.CreateTemp(c.walDir, "gfw-stage-")
	if err != nil {
		return "", err
	}
	if err = syncSegment(ctx, f, blocks, size); err != nil {
		os.Remove(f.Name())
		return "", err
	}
	return f.Name(), nil
}

func (c *Collector) stageFile(ctx context.Context, tx *sql.Tx, blocks []walBlock, tail int64, prepared string) error {
	var size int64
	for _, b := range blocks {
		size += int64(len(b.data))
	}
	var ok bool
	if err := tx.QueryRowContext(ctx, fitsWorkers, segmentCharge(size), c.journalAllowance()).Scan(&ok); err != nil {
		return err
	}
	if !ok {
		return errDiskLimit
	}
	if _, err := tx.ExecContext(ctx, "INSERT INTO packet_files VALUES(?,?)", tail, size); err != nil {
		return err
	}
	if prepared != "" {
		if err := os.Link(prepared, segmentPath(c.walDir, tail)); err != nil {
			return err
		}
		referenceSegment(blocks, tail)
	} else if err := c.writeSegment(ctx, blocks, tail, size); err != nil {
		return err
	}
	return c.syncDir()
}

func (c *Collector) writeSegment(ctx context.Context, blocks []walBlock, tail, size int64) (writeErr error) {
	path := segmentPath(c.walDir, tail)
	f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return err
	}
	defer func() {
		if writeErr != nil {
			os.Remove(path)
		}
	}()
	if err = syncSegment(ctx, f, blocks, size); err != nil {
		return err
	}
	referenceSegment(blocks, tail)
	return nil
}

func syncSegment(ctx context.Context, f *os.File, blocks []walBlock, size int64) error {
	if err := reserveSegment(f, size); err != nil {
		return errors.Join(err, f.Close())
	}
	// Disjoint extents may complete out of order. Publish their references
	// in the original order only after all writes succeeded.
	if err := writeExtents(ctx, f, blocks); err != nil {
		return errors.Join(err, f.Close())
	}
	return errors.Join(f.Sync(), f.Close())
}

func referenceSegment(blocks []walBlock, tail int64) {
	var off uint64
	for i, b := range blocks {
		ref := []byte{2}
		ref = binary.LittleEndian.AppendUint64(ref, uint64(tail))
		ref = binary.LittleEndian.AppendUint64(ref, off)
		ref = binary.LittleEndian.AppendUint32(ref, uint32(len(b.data)))
		ref = append(ref, b.data[1:5]...)
		blocks[i].data = ref
		off += uint64(len(b.data))
	}
}

func (c *Collector) syncDir() error {
	dir, err := os.Open(c.walDir)
	if err != nil {
		return err
	}
	return errors.Join(dir.Sync(), dir.Close())
}

func (c *Collector) resolveBlock(ref []byte) ([]byte, error) {
	var reader segmentReader
	defer reader.close()
	return reader.read(c.walDir, ref)
}

// Only one active file and scratch buffer per read snapshot. The caller
// copies a decoded block into the flight before taking the next one.
type segmentReader struct {
	file *os.File
	tail int64
	data []byte
}

func (r *segmentReader) close() {
	if r.file != nil {
		r.file.Close()
		r.file = nil
	}
}
func (r *segmentReader) read(dir string, ref []byte) ([]byte, error) {
	if len(ref) == 0 || ref[0] != 2 {
		return ref, nil
	}
	if len(ref) != 25 || dir == "" {
		return nil, errRow
	}
	le := binary.LittleEndian
	tail, off, size := int64(le.Uint64(ref[1:])), int64(le.Uint64(ref[9:])), le.Uint32(ref[17:])
	if tail < 1 || off < 0 || size <= blockHeader || size > BulkBytes {
		return nil, errRow
	}
	if r.file == nil || r.tail != tail {
		r.close()
		f, err := os.Open(segmentPath(dir, tail))
		if err != nil {
			return nil, err
		}
		r.file, r.tail = f, tail
	}
	if cap(r.data) < int(size) {
		r.data = make([]byte, size)
	}
	data := r.data[:size]
	if _, err := r.file.ReadAt(data, off); err != nil {
		return nil, err
	}
	if data[0] != 1 || le.Uint32(data[1:]) != le.Uint32(ref[21:]) {
		return nil, errRow
	}
	return data, nil
}

func retiredFiles(ctx context.Context, tx *sql.Tx, seq int64) ([]int64, error) {
	rows, err := tx.QueryContext(ctx, "DELETE FROM packet_files WHERE tail<=? RETURNING tail", seq)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var ids []int64
	for rows.Next() {
		var id int64
		if err = rows.Scan(&id); err != nil {
			return nil, err
		}
		ids = append(ids, id)
	}
	return ids, rows.Err()
}

func writeExtents(ctx context.Context, w io.WriterAt, blocks []walBlock) error {
	offsets := make([]int64, len(blocks))
	for i := 1; i < len(blocks); i++ {
		offsets[i] = offsets[i-1] + int64(len(blocks[i-1].data))
	}
	workers := min(4, runtime.GOMAXPROCS(0), max(1, len(blocks)))
	write := func(start int) error {
		for i := start; i < len(blocks); i += workers {
			if err := ctx.Err(); err != nil {
				return err
			}
			n, err := w.WriteAt(blocks[i].data, offsets[i])
			if err != nil {
				return err
			}
			if n != len(blocks[i].data) {
				return io.ErrShortWrite
			}
		}
		return nil
	}
	if workers == 1 {
		return write(0)
	}
	var wg sync.WaitGroup
	errs := make([]error, workers)
	for i := range workers {
		wg.Go(func() { errs[i] = write(i) })
	}
	wg.Wait()
	return errors.Join(errs...)
}

// workers is a staging area, never a second ACK cursor. The exclusive
// collector lock spans staging, publication and crash recovery. Slow data
// fsyncs do not occupy SQLite's only writer or stall another packet source.
type stagedWorkers struct {
	paths  []string
	charge int64
}

func (s stagedWorkers) cleanup() {
	for _, p := range s.paths {
		if p != "" {
			os.Remove(p)
		}
	}
}

const fitsWorkers = "SELECT page_count*page_size+" + fileBytes + "+? <= COALESCE(?,limit_mib*1048576) FROM pragma_page_count,pragma_page_size,queue_disk WHERE id=1"

// Preflight only. Other WALs may commit while a segment is staged.
func (c *Collector) journalAllowance() any {
	if set := c.journalSet(); set != nil {
		b := &set.budget
		b.mu.Lock()
		defer b.mu.Unlock()
		return b.allowance(c)
	}
	return nil
}

func (c *Collector) prepareWorkers(ctx context.Context, blocks []walBlock) (stagedWorkers, error) {
	var s stagedWorkers
	// Each reader can submit one complete ring window, split into
	// 512-row blocks without crossing a worker boundary.
	const maxBlocks = vppMaxReaders * ((ringSlots*ringRows + 511) / 512)
	if len(blocks) == 0 || len(blocks) > maxBlocks {
		return s, errRow
	}
	for _, b := range blocks {
		s.charge += segmentCharge(int64(len(b.data)))
	}
	var fits bool
	if err := c.reader.QueryRowContext(ctx, fitsWorkers, s.charge, c.journalAllowance()).Scan(&fits); err != nil {
		return s, err
	}
	if !fits {
		return s, errDiskLimit
	}
	s.paths = make([]string, len(blocks))
	errs := make([]error, len(blocks))
	var wg sync.WaitGroup
	width := min(len(blocks), runtime.GOMAXPROCS(0), 4)
	for lane := range width {
		wg.Go(func() {
			for i := lane; i < len(blocks); i += width {
				f, err := os.CreateTemp(c.walDir, "gfw-stage-")
				if err != nil {
					errs[i] = err
					return
				}
				s.paths[i] = f.Name()
				errs[i] = syncSegment(ctx, f, blocks[i:i+1], int64(len(blocks[i].data)))
				if errs[i] != nil {
					return
				}
			}
		})
	}
	wg.Wait()
	if err := errors.Join(errs...); err != nil {
		s.cleanup()
		return stagedWorkers{}, err
	}
	return s, nil
}

func (c *Collector) publishWorkers(ctx context.Context, tx *sql.Tx, blocks []walBlock, last int64, s stagedWorkers) error {
	// Recheck the budget after acquiring the writer, including concurrent commits.
	var fits bool
	if err := tx.QueryRowContext(ctx, fitsWorkers, s.charge, c.journalAllowance()).Scan(&fits); err != nil {
		return err
	}
	if !fits {
		return errDiskLimit
	}
	for i, b := range blocks {
		last += int64(b.count)
		size := int64(len(b.data))
		if _, err := tx.ExecContext(ctx, "INSERT INTO packet_workers VALUES(?,?,?,?)", last, b.worker, b.count, segmentCharge(size)); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, "INSERT INTO packet_files VALUES(?,?)", last, size); err != nil {
			return err
		}
		// link instead of rename: never replace an existing committed segment.
		if err := os.Link(s.paths[i], segmentPath(c.walDir, last)); err != nil {
			return err
		}
		referenceSegment(blocks[i:i+1], last)
		if err := os.Remove(s.paths[i]); err != nil {
			return err
		}
		s.paths[i] = ""
	}
	return c.syncDir()
}

func fitsAuditDisk(free uint64, blocks []walBlock) bool {
	const reserve = 64 << 20
	if free < reserve {
		return false
	}
	free -= reserve
	for _, b := range blocks {
		n := uint64(segmentCharge(int64(len(b.data))))
		if free < n {
			return false
		}
		free -= n
	}
	return true
}
