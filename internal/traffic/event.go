package traffic

const (
	Group         = 43014
	BatchSize     = 1000
	SeenCounter   = "gfw_traffic_seen"
	LoggedCounter = "gfw_traffic_logged"
)

type Event struct {
	QueueIDPlusOne       uint64 `json:"queue_id_plus_one,omitempty"`
	PacketID             string `json:"packet_id,omitempty"` // query-only, never an ACK key
	PacketCandidate      string `json:"packet_candidate,omitempty"`
	sessionStart         bool
	identity             vppIdentity
	worker               uint8   // VPP producer, local WAL routing only
	Ticket               uint32  `json:"audit_ticket,omitempty"`
	KernelUS             int64   `json:"kernel_us,omitempty"`
	Trace                string  `json:"trace,omitempty"`
	EventID              string  `json:"event_id"`
	Device               string  `json:"device"`
	Boot                 string  `json:"boot"`
	Namespace            string  `json:"namespace"`
	At                   int64   `json:"at_ms"`
	Kind                 string  `json:"kind"`
	Master               string  `json:"master,omitempty"`
	User                 string  `json:"user,omitempty"`
	Application          string  `json:"application,omitempty"`
	Category             string  `json:"category,omitempty"`
	Group                string  `json:"group,omitempty"`
	L7Action             string  `json:"l7_action,omitempty"`
	L7Ordinal            *uint8  `json:"l7_ordinal,omitempty"`
	FlowID               string  `json:"flow_id"`
	Zone                 uint16  `json:"zone"`
	SourceCountry        string  `json:"src_country,omitempty"`
	Source               string  `json:"src"`
	Destination          string  `json:"dst"`
	SourcePort           uint16  `json:"sport"`
	DestinationPort      uint16  `json:"dport"`
	ReplySource          string  `json:"reply_src"`
	ReplyDestination     string  `json:"reply_dst"`
	ReplySourcePort      uint16  `json:"reply_sport"`
	ReplyDestinationPort uint16  `json:"reply_dport"`
	Protocol             uint8   `json:"proto"`
	NAT                  bool    `json:"nat"`
	Bytes                *uint64 `json:"bytes"`
	Packets              *uint64 `json:"packets"`
	ReplyBytes           *uint64 `json:"reply_bytes"`
	ReplyPackets         *uint64 `json:"reply_packets"`
	RuleName             string  `json:"rule_name,omitempty"`
	Rule                 string  `json:"rule"`
	Revision             int64   `json:"revision"`
	Action               string  `json:"action"`
	Direction            string  `json:"direction"`
	In                   uint32  `json:"in_ifindex"`
	Out                  uint32  `json:"out_ifindex"`
}

type Batch struct {
	Cursor int64   `json:"cursor"`
	Events []Event `json:"events"`
}

type WorkerDepth struct {
	Rows  int64 `json:"rows"`
	Bytes int64 `json:"bytes"`
}
type Status struct {
	Async               *AsyncStats         `json:"async,omitempty"`
	Journals            []JournalStatus     `json:"journals,omitempty"`
	QueueMode           string              `json:"queue_mode"`
	FlightRows          int                 `json:"flight_rows"`
	DrainSeconds        *int64              `json:"drain_seconds,omitempty"`
	L7Received          uint64              `json:"l7_received"`
	WorkerQueues        map[int]WorkerDepth `json:"worker_queues,omitempty"`
	OutageRows          int64               `json:"outage_rows,omitempty"`
	OutageBytes         int64               `json:"outage_bytes,omitempty"`
	ConntrackLoss       uint64              `json:"conntrack_loss"`
	NFLOGLoss           uint64              `json:"nflog_loss"`
	AuditWindow         AuditWindow         `json:"audit_window"`
	Audit               AuditStats          `json:"audit"`
	History             []QueuePoint        `json:"history,omitempty"`
	DiskFree            *uint64             `json:"disk_free_bytes,omitempty"`
	DiskMiB             int                 `json:"disk_mib"`
	DiskUsedBytes       int64               `json:"disk_used_bytes"`
	DiskAllocatedBytes  int64               `json:"disk_allocated_bytes"`
	WriteRate           float64             `json:"write_rate"`
	AckRate             float64             `json:"ack_rate"`
	FillSeconds         *int64              `json:"fill_seconds,omitempty"`
	FillLimit           string              `json:"fill_limit,omitempty"`
	BufferPeak          uint64              `json:"buffer_peak"`
	BufferOverflow      uint64              `json:"buffer_overflow"`
	BufferLimit         int                 `json:"buffer_limit"`
	Run                 string              `json:"run"`
	ConntrackReceived   uint64              `json:"conntrack_received"`
	Buffered            int64               `json:"buffered"`
	WriteRetries        uint64              `json:"write_retries"`
	NFLOGReceived       uint64              `json:"nflog_received"`
	NFLOGInvalid        uint64              `json:"nflog_invalid"`
	Capacity            int                 `json:"capacity"`
	Queued              int                 `json:"queued"`
	Oldest              int64               `json:"oldest_ms"`
	Evicted             uint64              `json:"evicted"`
	Lost                uint64              `json:"lost"`
	IncompleteSnapshots uint64              `json:"incomplete_snapshots"`
	RateLimited         *uint64             `json:"rate_limited,omitempty"`
	Conntrack           bool                `json:"conntrack"`
	NFLOG               bool                `json:"nflog"`
	NFLOGConntrack      bool                `json:"nflog_conntrack"`
	Accounting          bool                `json:"accounting"`
	Error               string              `json:"error,omitempty"`
}
