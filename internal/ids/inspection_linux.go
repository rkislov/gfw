package ids

import (
	"errors"
	"fmt"
	"slices"

	"github.com/rkislov/gfw/internal/inspection"
)

func (r *Runtime) queueNumber() int {
	if r.profile.Inspect() {
		return r.profile.Queue()
	}
	return QueueNumber
}

func (r *Runtime) worker(p inspection.Profile) *Runtime {
	return &Runtime{tlsLog: r.tlsLog, path: r.path, work: r.work, db: r.db, uid: r.uid, gid: r.gid, profile: p}
}

// Each unique combination owns a dedicated NFQUEUE range, independently of the rule count.
// Keep prior listeners until the new table has been confirmed or rolled back.
func (r *Runtime) SyncProfiles(c Config, profiles []inspection.Profile) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	main, _ := c.split()
	return r.syncProfiles(main, profiles)
}

func (r *Runtime) syncProfiles(main Config, profiles []inspection.Profile) error {
	if err := ValidateProfiles(main, profiles); err != nil {
		return err
	}
	if r.workers == nil {
		r.workers = make(map[inspection.Profile]*Runtime)
	}
	for _, p := range profiles {
		if !p.Inspect() {
			continue
		}
		cfg := profileConfig(main, p)
		child := r.workers[p]
		if child != nil {
			if err := child.verify(cfg); err == nil {
				continue
			}
			if err := child.stop(); err != nil {
				return err
			}
		} else {
			child = r.worker(p)
			child.cpuSlot = r.nextSlot()
			r.workers[p] = child
		}
		if err := child.start(cfg); err != nil {
			return fmt.Errorf("Suricata NFQUEUE %s: %w", IPSQueues(p.Queue()), err)
		}
	}
	for p, child := range r.workers {
		if !slices.Contains(profiles, p) {
			if err := child.stop(); err != nil {
				return err
			}
			delete(r.workers, p)
		}
	}
	return nil
}

func (r *Runtime) verifyProfiles(main Config) error {
	for p, child := range r.workers {
		if err := child.verify(profileConfig(main, p)); err != nil {
			return fmt.Errorf("Suricata NFQUEUE %s: %w", IPSQueues(p.Queue()), err)
		}
	}
	return nil
}

func (r *Runtime) stopProfiles() error {
	var err error
	for p, child := range r.workers {
		if e := child.stop(); e != nil {
			err = errors.Join(err, e)
		} else {
			delete(r.workers, p)
		}
	}
	return err
}

func (r *Runtime) profileStatus(s *Status, snapshot *queueSnapshot) {
	for _, p := range inspection.All() {
		child := r.workers[p]
		if child == nil {
			continue
		}
		s.Dropped += child.dropped.Load()
		status := InspectionStatus{Profile: p, Queue: IPSQueues(p.Queue()).First}
		worker := child.current
		if worker != nil {
			var err error
			status.Stats, err = child.verifyQueue(worker.config, snapshot)
			status.Running = err == nil
		}
		if status.Running {
			if worker.config.FileIOC != nil {
				status.Files = &FileActivity{Hashes: worker.files.hashes, Started: worker.files.started}
				worker.files.addTo(status.Files)
				if s.FileActivity != nil {
					worker.files.addTo(s.FileActivity)
				}
			}
		} else {
			s.Running = false
			s.Error = fmt.Sprintf("Недоступен профиль Suricata NFQUEUE %s", IPSQueues(p.Queue()))
		}
		s.Inspections = append(s.Inspections, status)
	}
}
