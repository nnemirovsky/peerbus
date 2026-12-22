package oauthtest

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
)

// DocumentServer serves a client ID metadata document on a loopback TLS
// listener. A broker test points its document fetcher at it (the real
// fetcher refuses loopback addresses by design) and names URL as the client
// id, or another URL it maps to this server.
type DocumentServer struct {
	srv  *httptest.Server
	hits atomic.Int64

	mu     sync.Mutex
	doc    []byte
	header http.Header
}

// DocumentPath is the path the document is served at.
const DocumentPath = "/client.json"

// NewDocumentServer starts the server. Close it when the test ends.
func NewDocumentServer() *DocumentServer {
	d := &DocumentServer{header: http.Header{"Content-Type": {"application/json"}}}
	d.srv = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		d.hits.Add(1)
		d.mu.Lock()
		doc, header := d.doc, d.header.Clone()
		d.mu.Unlock()
		if r.URL.Path != DocumentPath || doc == nil {
			http.NotFound(w, r)
			return
		}
		for k, v := range header {
			w.Header()[k] = v
		}
		_, _ = w.Write(doc)
	}))
	return d
}

// URL returns the address of the document.
func (d *DocumentServer) URL() string { return d.srv.URL + DocumentPath }

// HTTPClient returns a client that trusts the server's certificate.
func (d *DocumentServer) HTTPClient() *http.Client { return d.srv.Client() }

// Hits returns how many requests the server has answered.
func (d *DocumentServer) Hits() int { return int(d.hits.Load()) }

// Close stops the server.
func (d *DocumentServer) Close() { d.srv.Close() }

// Publish sets the document: client_id, client_name and redirect_uris, and
// the members of extra on top of them.
func (d *DocumentServer) Publish(clientID, name string, redirectURIs []string, extra map[string]any) {
	doc := map[string]any{"client_id": clientID, "client_name": name, "redirect_uris": redirectURIs}
	for k, v := range extra {
		doc[k] = v
	}
	b, err := json.Marshal(doc)
	if err != nil {
		panic("oauthtest: " + err.Error())
	}
	d.mu.Lock()
	d.doc = b
	d.mu.Unlock()
}

// SetHeader sets a header of the answer (Cache-Control, for the freshness of
// the cached document).
func (d *DocumentServer) SetHeader(key, value string) {
	d.mu.Lock()
	d.header.Set(key, value)
	d.mu.Unlock()
}
