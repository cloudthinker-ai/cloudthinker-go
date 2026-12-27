package cloudthinker

import (
	"context"
	"encoding/json"
	"fmt"
	"iter"
	"time"
)

type pageWire[T any] struct {
	Items      []T     `json:"items"`
	NextCursor *string `json:"next_cursor"`
}

type pageContinuation struct {
	transport   *transport
	method      string
	path        string
	baseQuery   []QueryParam
	retryPolicy RetryPolicy
	timeout     time.Duration
}

// Page represents a single page of cursor-paginated results from the
// CloudThinker API, carrying continuation state for fetching subsequent pages.
type Page[T any] struct {
	Items      []T
	NextCursor string
	HasMore    bool
	Meta       Meta

	cont *pageContinuation
}

func decodePage[T any](body []byte, meta Meta, cont *pageContinuation) (*Page[T], error) {
	var wire pageWire[T]
	if err := json.Unmarshal(body, &wire); err != nil {
		return nil, &DecodeError{
			Message:    fmt.Sprintf("failed to decode paginated response: %v", err),
			StatusCode: meta.StatusCode,
			RequestID:  meta.RequestID,
			Err:        err,
		}
	}
	cursor := ""
	hasMore := false
	if wire.NextCursor != nil && *wire.NextCursor != "" {
		cursor = *wire.NextCursor
		hasMore = true
	}
	return &Page[T]{
		Items:      wire.Items,
		NextCursor: cursor,
		HasMore:    hasMore,
		Meta:       meta,
		cont:       cont,
	}, nil
}

// TypedPage converts a Page[json.RawMessage] into a strongly typed Page[T]
// while preserving its cursor continuation state so subsequent pages decode
// directly into T.
func TypedPage[T any](raw *Page[json.RawMessage]) (*Page[T], error) {
	if raw == nil {
		return nil, &ConfigError{Message: "page must not be nil."}
	}
	items := make([]T, len(raw.Items))
	for i, elem := range raw.Items {
		var decoded T
		if err := json.Unmarshal(elem, &decoded); err != nil {
			return nil, &DecodeError{
				Message:    fmt.Sprintf("failed to decode paginated item %d: %v", i, err),
				StatusCode: raw.Meta.StatusCode,
				RequestID:  raw.Meta.RequestID,
				Err:        err,
			}
		}
		items[i] = decoded
	}
	return &Page[T]{
		Items:      items,
		NextCursor: raw.NextCursor,
		HasMore:    raw.HasMore,
		Meta:       raw.Meta,
		cont:       raw.cont,
	}, nil
}

// Next fetches the next page using the stored cursor, or returns (nil, nil)
// when no further pages exist.
func (p *Page[T]) Next(ctx context.Context) (*Page[T], error) {
	if p == nil || !p.HasMore || p.NextCursor == "" || p.cont == nil {
		return nil, nil
	}
	if ctx == nil {
		return nil, &ConfigError{Message: "context must not be nil."}
	}
	query := make([]QueryParam, 0, len(p.cont.baseQuery)+1)
	for _, pair := range p.cont.baseQuery {
		if pair.Name != "cursor" {
			query = append(query, pair)
		}
	}
	query = append(query, QueryParam{Name: "cursor", Value: p.NextCursor})

	targetURL, err := p.cont.transport.buildURL(p.cont.path, query)
	if err != nil {
		return nil, err
	}
	raw, err := p.cont.transport.send(ctx, p.cont.method, targetURL, nil, sendOptions{
		policy:  p.cont.retryPolicy,
		timeout: p.cont.timeout,
	})
	if err != nil {
		return nil, err
	}
	return decodePage[T](raw.bytes, raw.meta, p.cont)
}

// Pager returns a classic stateful Pager[T] starting at p.
func (p *Page[T]) Pager() *Pager[T] {
	return NewPager(p)
}

// All returns a Go 1.23+ iter.Seq2 iterator that streams every item across p
// and all subsequent pages until exhaustion, early break, or error.
func (p *Page[T]) All(ctx context.Context) iter.Seq2[T, error] {
	return func(yield func(T, error) bool) {
		var zero T
		cur := p
		for cur != nil {
			for _, item := range cur.Items {
				if !yield(item, nil) {
					return
				}
			}
			if !cur.HasMore || cur.NextCursor == "" {
				return
			}
			nextPage, err := cur.Next(ctx)
			if err != nil {
				yield(zero, err)
				return
			}
			cur = nextPage
		}
	}
}

// Pager iterates across cursor-paginated results using the classic
// Next(ctx)/Value()/Err() pattern, and also supports Go 1.23+ All(ctx).
type Pager[T any] struct {
	page  *Page[T]
	index int
	cur   T
	err   error
	done  bool
}

// NewPager creates a Pager[T] starting from an initial Page[T].
func NewPager[T any](first *Page[T]) *Pager[T] {
	return &Pager[T]{
		page:  first,
		index: 0,
		done:  first == nil,
	}
}

// Next advances the pager to the next item, transparently fetching subsequent
// pages as needed. It returns false when exhausted or on error; always check
// Err() after the loop exits.
func (p *Pager[T]) Next(ctx context.Context) bool {
	if p == nil || p.done || p.err != nil {
		return false
	}
	for {
		if p.page == nil {
			p.done = true
			return false
		}
		if p.index < len(p.page.Items) {
			p.cur = p.page.Items[p.index]
			p.index++
			return true
		}
		if !p.page.HasMore || p.page.NextCursor == "" {
			p.done = true
			return false
		}
		nextPage, err := p.page.Next(ctx)
		if err != nil {
			p.err = err
			p.done = true
			return false
		}
		p.page = nextPage
		p.index = 0
	}
}

// Value returns the current item selected by the most recent call to Next.
func (p *Pager[T]) Value() T {
	if p == nil {
		var zero T
		return zero
	}
	return p.cur
}

// Err returns the first error encountered during pagination, if any.
func (p *Pager[T]) Err() error {
	if p == nil {
		return nil
	}
	return p.err
}

// Page returns the most recently fetched Page[T] so callers can inspect Meta.
func (p *Pager[T]) Page() *Page[T] {
	if p == nil {
		return nil
	}
	return p.page
}

// All returns a Go 1.23+ iter.Seq2 iterator backed by this Pager.
func (p *Pager[T]) All(ctx context.Context) iter.Seq2[T, error] {
	return func(yield func(T, error) bool) {
		var zero T
		for p.Next(ctx) {
			if !yield(p.Value(), nil) {
				return
			}
		}
		if err := p.Err(); err != nil {
			yield(zero, err)
		}
	}
}
