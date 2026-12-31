package traffic

import "context"

// WalkExport visits matching rows in FIFO order without building a slice of
// events. The caller must roll back any side effects on error, including a
// malformed final row. The original bulk stays intact for ACK and retry.
func (b Bulk) WalkExport(ctx context.Context, filter ExportFilter, visit func(Event) error) error {
	if b.Count < 0 || b.Count > BulkSize || len(b.Body) > BulkBytes {
		return errRow
	}
	match, err := filter.Compile()
	if err != nil {
		return err
	}
	for range b.Count {
		if err := ctx.Err(); err != nil {
			return err
		}
		// Validate the full wire row, borrowing strings only while selecting.
		// Packet audit and VPP traffic never match a SIEM subscription.
		var raw nativeStrings
		e, next, err := decodeRow(b.Body, false, false, &raw)
		if err != nil {
			return err
		}
		if len(raw.id) == 0 || e.Kind == "packet" || e.Kind == "vpp" || e.Kind == "l7" {
			b.Body = next
			continue
		}
		if filter.Rule != "" {
			e.Rule = string(raw.rule)
		}
		if filter.IP != "" {
			e.Source, e.Destination = string(raw.src), string(raw.dst)
			e.ReplySource, e.ReplyDestination = string(raw.rs), string(raw.rd)
		}
		if match(e) {
			// Use the canonical decoder so queued events own their strings and
			// counters, including the distinction between absent and zero.
			event, _, err := readRow(b.Body)
			if err != nil {
				return err
			}
			if err := visit(event); err != nil {
				return err
			}
		}
		b.Body = next
	}
	if len(b.Body) != 0 {
		return errRow
	}
	return nil
}
