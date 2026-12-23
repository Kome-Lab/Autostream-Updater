package registry

import "context"

const ProductReadModeV3 = "v3-completion-read-only"

// ProductReadQuery is an explicit in-process entry for a product caller that
// already owns a qualified read-only Registry composition. A Call must come
// from its existing trusted authentication boundary, never from request JSON.
type ProductReadQuery struct {
	preflight *ConditionalCommitPreflight
}

// ProductReadStatus does not disclose target IDs, references or original
// requests. It has no authority, Writer or reusable capability.
type ProductReadStatus struct {
	Status PreflightStatus `json:"status"`
}

func (ProductReadStatus) AuthorizesMutation() bool { return false }
func (ProductReadStatus) ReusableForCommit() bool  { return false }

func NewProductReadQuery(p *ConditionalCommitPreflight) (*ProductReadQuery, error) {
	if p == nil || p.port == nil || p.port.owner == nil || p.closure == nil ||
		readNilPort(p.authorizer) || readNilPort(p.verifier) || readNilPort(p.guard) {
		return nil, invalid("product_read.dependencies")
	}
	p.port.owner.gate.Lock()
	writeCapable := p.port.owner.writerConfigured || p.port.owner.writePool != nil
	p.port.owner.gate.Unlock()
	if writeCapable {
		return nil, invalid("product_read.writer_configured")
	}
	return &ProductReadQuery{preflight: p}, nil
}

func (q *ProductReadQuery) Query(ctx context.Context, mode string, call Call, encoded []byte) ProductReadStatus {
	if q == nil || q.preflight == nil || ctx == nil || mode != ProductReadModeV3 {
		return ProductReadStatus{Status: PreflightRejected}
	}
	if ctx.Err() != nil {
		return ProductReadStatus{Status: PreflightUnknown}
	}
	if validateCall(call) != nil {
		return ProductReadStatus{Status: PreflightRejected}
	}
	result, err := q.preflight.CheckEncoded(ctx, call, encoded)
	if ctx.Err() != nil {
		return ProductReadStatus{Status: PreflightUnknown}
	}
	if result.Status == PreflightRejected || result.Status == PreflightConflict {
		return ProductReadStatus{Status: result.Status}
	}
	if err != nil {
		return ProductReadStatus{Status: PreflightUnknown}
	}
	switch result.Status {
	case PreflightEligible, PreflightUnknown:
		return ProductReadStatus{Status: result.Status}
	default:
		return ProductReadStatus{Status: PreflightUnknown}
	}
}
