package cli

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"sync/atomic"
	"time"

	"github.com/nnemirovsky/peerbus/internal/client"
	"github.com/nnemirovsky/peerbus/internal/oauth"
	"github.com/nnemirovsky/peerbus/internal/wire"
)

const (
	// callbackPath is the path of the loopback address the browser login
	// listens on.
	callbackPath = "/callback"
	// browserStateBytes and browserVerifierBytes are the random bytes of the
	// state and of the PKCE verifier of a browser login.
	browserStateBytes    = 24
	browserVerifierBytes = 32
	// browserShutdown bounds how long the listener lets its last answer go
	// out before it is closed.
	browserShutdown = 2 * time.Second
	// browserHeaderTimeout bounds the read of a request header on the listener.
	browserHeaderTimeout = 10 * time.Second
	// msgCallbackDone is the whole page the browser login answers with.
	msgCallbackDone = "peerbus: you can close this tab\n"
)

// The fixed messages of a browser login that did not end in a token. None of
// them repeats anything the callback carried.
const (
	msgBrowserDenied = "this login is not allowed on this broker, or the sign-in was cancelled"
	msgBrowserFailed = "the sign-in could not be completed: run `peerbus login --browser` again"
	msgBrowserGone   = "the sign-in expired or was used already: run `peerbus login --browser` again"
)

// callbackResult is what the one accepted callback carried.
type callbackResult struct {
	code, errCode string
}

// listenLoopback listens on a free port of the IPv4 loopback address, or of
// the IPv6 one when the first is not available. The address is the one the
// broker is told to send the browser to.
func (a *app) listenLoopback() (net.Listener, string, error) {
	listen := a.env.listen
	if listen == nil {
		listen = net.Listen
	}
	ln, err := listen("tcp", "127.0.0.1:0")
	host := "127.0.0.1"
	if err != nil {
		if ln, err = listen("tcp", "[::1]:0"); err != nil {
			return nil, "", err
		}
		host = "[::1]"
	}
	_, port, err := net.SplitHostPort(ln.Addr().String())
	if err != nil {
		_ = ln.Close()
		return nil, "", err
	}
	return ln, "http://" + host + ":" + port + callbackPath, nil
}

// randomText returns n random bytes in base64url without padding.
func randomText(n int) (string, error) {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}

// loginBrowser implements `login --browser`: it listens on a loopback
// address, has the broker make a sign-in address for it, waits for the one
// callback that carries its state and finishes the login with the one-time
// code and the verifier it kept.
func (a *app) loginBrowser(ctx context.Context, c *client.Client, r Resolved, o loginOptions, info wire.InfoReply) error {
	state, err := randomText(browserStateBytes)
	if err != nil {
		return failWrap(err, "cannot make a state")
	}
	verifier, err := randomText(browserVerifierBytes)
	if err != nil {
		return failWrap(err, "cannot make a verifier")
	}
	ln, redirect, err := a.listenLoopback()
	if err != nil {
		return failWrap(err, "cannot listen on the loopback address")
	}
	got := make(chan callbackResult, 1)
	srv := &http.Server{Handler: callbackHandler(state, got), ReadHeaderTimeout: browserHeaderTimeout}
	go func() { _ = srv.Serve(ln) }()
	defer func() {
		sctx, cancel := context.WithTimeout(context.Background(), browserShutdown)
		defer cancel()
		if srv.Shutdown(sctx) != nil {
			_ = srv.Close()
		}
		// The server closes only a listener that Serve has taken already, and
		// a refused start can get here before that.
		_ = ln.Close()
	}()

	begun, err := c.BrowserStart(ctx, wire.BrowserStartRequest{
		RedirectURI: redirect, State: state,
		CodeChallenge: oauth.S256(verifier), CodeChallengeMethod: oauth.MethodS256,
	})
	if err != nil {
		return failWrap(err, "cannot start the login")
	}
	expires := a.now().Add(time.Duration(begun.ExpiresIn) * time.Second)
	_, _ = fmt.Fprintf(a.stderr(), "Open this address in a browser to sign in: %s\n"+
		"The sign-in expires at %s.\n"+
		"If the browser is on another computer, copy the address it ends on and run `peerbus login --paste` on this computer.\n",
		begun.URL, expires.UTC().Format(time.RFC3339))

	after := a.env.after
	if after == nil {
		after = time.After
	}
	var res callbackResult
	select {
	case res = <-got:
	case <-after(time.Duration(begun.ExpiresIn) * time.Second):
		return failf("the sign-in expired: run `peerbus login --browser` again")
	case <-ctx.Done():
		return failWrap(errInterrupted, "the sign-in was stopped")
	}
	switch {
	case res.errCode == oauth.CodeAccessDenied:
		return failf("%s", msgBrowserDenied)
	case res.errCode != "" || res.code == "":
		return failf("%s", msgBrowserFailed)
	}
	reply, err := c.BrowserFinish(ctx, wire.BrowserFinishRequest{Handle: begun.Handle, Code: res.code, CodeVerifier: verifier})
	switch {
	case wire.IsCode(err, wire.CodeNotAllowed):
		return loginError(errLoginDenied)
	case wire.IsCode(err, wire.CodeUnknownHandle):
		return failf("%s", msgBrowserGone)
	case err != nil:
		return failWrap(err, "cannot complete the login")
	case reply.Status != wire.DeviceStatusOK || reply.Token == "":
		return failf("%s", msgBrowserFailed)
	}
	return a.saveLogin(ctx, r, reply, info.Auth.Provider, o.githubAPIURL)
}

// callbackHandler answers the loopback address. Only a GET of the callback
// path that carries the login's state is taken, once; anything else gets a
// plain 400 and the wait goes on.
func callbackHandler(state string, got chan<- callbackResult) http.Handler {
	var taken atomic.Bool
	reply := func(w http.ResponseWriter, status int, text string) {
		h := w.Header()
		h.Set("Content-Type", "text/plain; charset=utf-8")
		h.Set("Cache-Control", "no-store")
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("X-Content-Type-Options", "nosniff")
		w.WriteHeader(status)
		_, _ = w.Write([]byte(text))
	}
	return http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		q := callbackQuery(req)
		code, errCode := q.Get(oauth.ParamCode), q.Get(oauth.ParamError)
		ok := req.Method == http.MethodGet && req.URL.Path == callbackPath &&
			subtle.ConstantTimeCompare([]byte(q.Get(oauth.ParamState)), []byte(state)) == 1 &&
			(code != "" || errCode != "")
		if !ok {
			reply(w, http.StatusBadRequest, "peerbus: not the sign-in this client waits for\n")
			return
		}
		if !taken.CompareAndSwap(false, true) {
			reply(w, http.StatusBadRequest, "peerbus: the sign-in was received already\n")
			return
		}
		got <- callbackResult{code: code, errCode: errCode}
		reply(w, http.StatusOK, msgCallbackDone)
	})
}

// callbackQuery returns the pairs of the query of req that parse.
func callbackQuery(req *http.Request) url.Values {
	q, _ := url.ParseQuery(req.URL.RawQuery) // the pairs that parse are kept; the error is dropped
	return q
}
