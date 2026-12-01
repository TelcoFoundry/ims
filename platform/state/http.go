// Copyright (c) 2026 MakeMyTechnology. All rights reserved.
//
// HTTP surface of the state tier — the local analog of Nudsf
// (TS 29.598 Nudsf_DataRepository: records addressed by storage and
// record ID, PUT/GET/DELETE semantics).
//
//	PUT    /nudsf-dr/v1/{realm}/{storage}/records/{recordID}
//	GET    /nudsf-dr/v1/{realm}/{storage}/records/{recordID}
//	DELETE /nudsf-dr/v1/{realm}/{storage}/records/{recordID}
//	GET    /nudsf-dr/v1/{realm}/{storage}/records?prefix=x   (List)
//
// TTL rides in the X-Record-Expires header (RFC 3339) so the body
// stays exactly the caller's opaque record.
//
// Server wraps any Store; Client implements Store over this surface.
// Both keep to stdlib net/http. Client pools connections (default
// Transport) — at 500M scale the statestore endpoint is a fronting
// LB over a sharded cluster, and this client neither knows nor cares.
package state

import (
	"bytes"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

const basePath = "/nudsf-dr/v1/"

// Server exposes a Store over HTTP.
type Server struct{ S Store }

func (srv *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	rest, ok := strings.CutPrefix(r.URL.Path, basePath)
	if !ok {
		http.NotFound(w, r)
		return
	}
	parts := strings.Split(rest, "/")
	// {realm}/{storage}/records[/{id}]  or  {realm}/{storage}/counters/{id}/incr
	if len(parts) < 3 {
		http.NotFound(w, r)
		return
	}
	realm, storage := parts[0], parts[1]

	if parts[2] == "counters" {
		// POST {realm}/{storage}/counters/{id}/incr
		if r.Method != http.MethodPost || len(parts) != 5 || parts[4] != "incr" {
			http.Error(w, "use POST .../counters/{id}/incr", http.StatusBadRequest)
			return
		}
		id, _ := url.PathUnescape(parts[3])
		v, err := srv.S.Incr(realm, storage, id)
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		fmt.Fprintf(w, "%d", v)
		return
	}
	if parts[2] != "records" {
		http.NotFound(w, r)
		return
	}

	if len(parts) == 3 { // collection
		if r.Method != http.MethodGet {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		ids, err := srv.S.List(realm, storage, r.URL.Query().Get("prefix"))
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "text/plain")
		for _, id := range ids {
			fmt.Fprintln(w, id)
		}
		return
	}

	id, err := url.PathUnescape(strings.Join(parts[3:], "/"))
	if err != nil {
		http.Error(w, "bad record id", http.StatusBadRequest)
		return
	}
	switch r.Method {
	case http.MethodGet:
		rec, err := srv.S.Get(realm, storage, id)
		if err != nil {
			http.Error(w, "not found", http.StatusNotFound)
			return
		}
		if !rec.ExpiresAt.IsZero() {
			w.Header().Set("X-Record-Expires", rec.ExpiresAt.UTC().Format(time.RFC3339Nano))
		}
		if rec.ContentType != "" {
			w.Header().Set("Content-Type", rec.ContentType)
		}
		w.Write(rec.Body)
	case http.MethodPut:
		body, err := io.ReadAll(io.LimitReader(r.Body, 1<<20))
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		rec := Record{Body: body, ContentType: r.Header.Get("Content-Type")}
		if exp := r.Header.Get("X-Record-Expires"); exp != "" {
			t, err := time.Parse(time.RFC3339Nano, exp)
			if err != nil {
				http.Error(w, "bad X-Record-Expires", http.StatusBadRequest)
				return
			}
			rec.ExpiresAt = t
		}
		if err := srv.S.Put(realm, storage, id, rec); err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	case http.MethodDelete:
		if err := srv.S.Delete(realm, storage, id); err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	default:
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
	}
}

// Client is a Store over the HTTP surface above.
type Client struct {
	base string
	hc   *http.Client
}

func NewClient(endpoint string) *Client {
	return &Client{
		base: strings.TrimSuffix(endpoint, "/") + basePath,
		// 5s cap: the state tier is on the CSCF fast path; a hung
		// store must surface as a 504-class failure, not a stuck
		// SIP transaction that outlives Timer B.
		hc: &http.Client{Timeout: 5 * time.Second},
	}
}

func (c *Client) recURL(realm, storage, id string) string {
	return c.base + realm + "/" + storage + "/records/" + url.PathEscape(id)
}

func (c *Client) Get(realm, storage, id string) (Record, error) {
	resp, err := c.hc.Get(c.recURL(realm, storage, id))
	if err != nil {
		return Record{}, err
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusNotFound {
		return Record{}, ErrNotFound
	}
	if resp.StatusCode != http.StatusOK {
		return Record{}, fmt.Errorf("state: GET %s: %s", id, resp.Status)
	}
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return Record{}, err
	}
	rec := Record{Body: body, ContentType: resp.Header.Get("Content-Type")}
	if exp := resp.Header.Get("X-Record-Expires"); exp != "" {
		rec.ExpiresAt, _ = time.Parse(time.RFC3339Nano, exp)
	}
	return rec, nil
}

func (c *Client) Put(realm, storage, id string, rec Record) error {
	req, err := http.NewRequest(http.MethodPut, c.recURL(realm, storage, id), bytes.NewReader(rec.Body))
	if err != nil {
		return err
	}
	if rec.ContentType != "" {
		req.Header.Set("Content-Type", rec.ContentType)
	}
	if !rec.ExpiresAt.IsZero() {
		req.Header.Set("X-Record-Expires", rec.ExpiresAt.UTC().Format(time.RFC3339Nano))
	}
	resp, err := c.hc.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusNoContent {
		return fmt.Errorf("state: PUT %s: %s", id, resp.Status)
	}
	return nil
}

func (c *Client) Delete(realm, storage, id string) error {
	req, err := http.NewRequest(http.MethodDelete, c.recURL(realm, storage, id), nil)
	if err != nil {
		return err
	}
	resp, err := c.hc.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusNoContent {
		return fmt.Errorf("state: DELETE %s: %s", id, resp.Status)
	}
	return nil
}

func (c *Client) Incr(realm, storage, id string) (uint64, error) {
	u := c.base + realm + "/" + storage + "/counters/" + url.PathEscape(id) + "/incr"
	resp, err := c.hc.Post(u, "text/plain", nil)
	if err != nil {
		return 0, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return 0, fmt.Errorf("state: INCR %s: %s", id, resp.Status)
	}
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return 0, err
	}
	var v uint64
	if _, err := fmt.Sscanf(string(body), "%d", &v); err != nil {
		return 0, err
	}
	return v, nil
}

func (c *Client) List(realm, storage, prefix string) ([]string, error) {
	u := c.base + realm + "/" + storage + "/records"
	if prefix != "" {
		u += "?prefix=" + url.QueryEscape(prefix)
	}
	resp, err := c.hc.Get(u)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("state: LIST: %s", resp.Status)
	}
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, err
	}
	var out []string
	for _, line := range strings.Split(string(body), "\n") {
		if line = strings.TrimSpace(line); line != "" {
			out = append(out, line)
		}
	}
	return out, nil
}
