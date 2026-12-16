package atlas

import "sync"

// The ledger and a pending TLS repair may own the same range. All references
// are counted under Session.mu. Only recycle after copying to the wire buffer.
type reservation struct {
	body []byte
	refs int
}

// Pool common exact sizes only. A tiny write must not hold a full segment
// against a one-byte credit. Irregular sizes are allocated at their true size.
var (
	ranges    [257]sync.Pool
	datagrams [10]sync.Pool
)

func rangePool(n int) *sync.Pool {
	if n > 0 && n <= 32<<10 && n%128 == 0 {
		return &ranges[n/128]
	}
	if n >= 2 && n <= maxPayload+2 && (n-2)%128 == 0 {
		return &datagrams[(n-2)/128]
	}
	return nil
}

// The caller must fill the entire slice before handing it to a reader.
func borrow(n int) *reservation {
	var r *reservation
	if pool := rangePool(n); pool != nil {
		r, _ = pool.Get().(*reservation)
	}
	if r == nil {
		r = &reservation{body: make([]byte, n)}
	}
	r.refs = 1
	return r
}

func retain(b []byte) *reservation {
	r := borrow(len(b))
	copy(r.body, b)
	return r
}

func (r *reservation) recycle() {
	if pool := rangePool(len(r.body)); pool != nil {
		pool.Put(r)
	}
}

func (s *Session) release(r *reservation) {
	r.refs--
	if r.refs == 0 {
		full := s.stats.BufferBytes == uint64(s.txLimit)
		s.stats.BufferBytes -= uint64(len(r.body))
		r.recycle()
		if full {
			s.resumeAll()
		}
	}
}
