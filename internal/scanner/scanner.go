package scanner

import (
	"context"
	"net/http"

	"github.com/cobbbex/pinkglasses/internal/scanproto"
)

// Scanner runs pipeline stages. Detected holds the worker's capabilities so a
// stage can pick SYN vs connect scan, etc.
type Scanner struct {
	Detected map[scanproto.Capability]bool
	// ProviderConfig is subfinder's generated provider-config.yaml path, or ""
	// when no passive-source API keys are configured.
	ProviderConfig string
	// Upload stores an artifact (screenshot, raw tool output) and returns the
	// object key. Nil in stage-test mode, where nothing is persisted.
	Upload func(ctx context.Context, key string, data []byte) (string, error)
	// Evidence stores kept response bodies and certificate chains through
	// the gateway. Nil in stage-test mode: responses are then reported
	// without a body reference.
	Evidence EvidenceSink
	// Authorize adds the worker's credential to a request bound for the
	// gateway, which is where wordlists are fetched from. Nil in stage-test
	// mode, where lists come from disk.
	Authorize func(req *http.Request)
}

// New builds a Scanner with detected capabilities.
func New(caps map[scanproto.Capability]bool) *Scanner { return &Scanner{Detected: caps} }

// Run executes a job's stage and returns observations (facts only).
func (s *Scanner) Run(ctx context.Context, job scanproto.Job) ([]scanproto.Observation, error) {
	switch job.Stage {
	case scanproto.StagePassiveEnum:
		return s.passiveEnum(ctx, job)
	case scanproto.StageDNSBrute:
		return s.dnsBrute(ctx, job)
	case scanproto.StageDNSResolve:
		return s.dnsResolve(ctx, job)
	case scanproto.StageIPEnrich:
		return s.ipEnrich(ctx, job)
	case scanproto.StagePortScan:
		return s.portScan(ctx, job)
	case scanproto.StageServiceProbe:
		return s.serviceProbe(ctx, job)
	case scanproto.StageTechDetect:
		return s.techDetect(ctx, job)
	case scanproto.StageScreenshot:
		return s.screenshot(ctx, job)
	case scanproto.StageDirBrute:
		return s.dirBrute(ctx, job)
	case scanproto.StageVulnCheck:
		return s.vulnCheck(ctx, job)
	default:
		return nil, nil
	}
}

// EvidenceSink is where a worker sends the blobs a web stage keeps: it asks
// which hashes the control plane is missing and sends only those
// (internal/agentapi/evidence.go).
type EvidenceSink interface {
	Missing(ctx context.Context, shas []string) ([]string, error)
	Put(ctx context.Context, sha string, gz []byte) error
}
