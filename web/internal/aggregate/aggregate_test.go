package aggregate

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

const runName = "run_019b4c7e-0002-7000-8000-000000015838"

// controller is a fake whose answers are looked up by path (without the query).
type controller struct {
	mu       sync.Mutex
	answers  map[string]string
	broken   map[string]int
	requests []*http.Request
	delay    time.Duration
	now, top atomic.Int32
}

func (c *controller) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	now := c.now.Add(1)
	defer c.now.Add(-1)
	for top := c.top.Load(); now > top && !c.top.CompareAndSwap(top, now); top = c.top.Load() {
	}
	time.Sleep(c.delay)
	c.mu.Lock()
	c.requests = append(c.requests, r)
	body, ok := c.answers[r.URL.Path]
	status := c.broken[r.URL.Path]
	c.mu.Unlock()
	switch {
	case status != 0:
		w.WriteHeader(status)
		fmt.Fprint(w, `{"code":"internal","message":"the store is unavailable"}`)
	case !ok:
		w.WriteHeader(http.StatusNotFound)
		fmt.Fprint(w, `{"code":"not_found","message":"not found"}`)
	default:
		fmt.Fprint(w, body)
	}
}

func serve(t *testing.T, c *controller, clientHeader string) *httptest.Server {
	t.Helper()
	upstream := httptest.NewServer(c)
	t.Cleanup(upstream.Close)
	server := New(upstream.URL, clientHeader)
	mux := http.NewServeMux()
	mux.HandleFunc("GET /run/{id}", server.Run)
	mux.HandleFunc("GET /run/{id}/summary", server.Details)
	mux.HandleFunc("GET /shell", server.Shell)
	mux.HandleFunc("GET /work", server.Work)
	mux.HandleFunc("GET /workers", server.Workers)
	front := httptest.NewServer(mux)
	t.Cleanup(front.Close)
	return front
}

func ask(t *testing.T, url string, header http.Header) (int, map[string]any, http.Header) {
	t.Helper()
	request, _ := http.NewRequest(http.MethodGet, url, nil)
	if header == nil {
		header = http.Header{"Cookie": {sessionCookie + "=secret; other=1"}}
	}
	request.Header = header
	response, err := http.DefaultClient.Do(request)
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	var body map[string]any
	if err := json.NewDecoder(response.Body).Decode(&body); err != nil {
		t.Fatal(err)
	}
	return response.StatusCode, body, response.Header
}

// dig walks a decoded body by object keys and array indexes.
func dig(t *testing.T, value any, keys ...any) any {
	t.Helper()
	for _, key := range keys {
		switch key := key.(type) {
		case string:
			object, ok := value.(map[string]any)
			if !ok {
				t.Fatalf("no object at %q in %v", key, value)
			}
			value = object[key]
		case int:
			list, ok := value.([]any)
			if !ok || key >= len(list) {
				t.Fatalf("no element %d in %v", key, value)
			}
			value = list[key]
		}
	}
	return value
}

func equal(t *testing.T, what string, got, want any) {
	t.Helper()
	if fmt.Sprint(got) != fmt.Sprint(want) {
		t.Errorf("%s: got %v, want %v", what, got, want)
	}
}

func aRun() *controller {
	run := "/api/v1/runs/" + runName
	return &controller{broken: map[string]int{}, answers: map[string]string{
		run: `{"repository":{"tenant":"acme","name":"app"},"ref":"refs/heads/main","pr":7,"jobs":[
			{"id":"job_1","name":"lint","state":"passed","terminal":true,"attempt":"att_1"},
			{"id":"job_2","name":"test","state":"failed","terminal":true,"attempt":"att_2","failure":{"test":"a::b"}},
			{"id":"job_3","name":"build","state":"running","terminal":false,"attempt":"att_3"},
			{"id":"job_4","name":"ship","state":"skipped","terminal":true,"attempt":null}]}`,
		run + "/artifacts":                      `{"artifacts":[{"id":"a"}]}`,
		run + "/summaries":                      `{"jobs":[{"name":"test"}]}`,
		"/api/v1/attempts/att_1/summary":        `{"present":true,"caches":[]}`,
		"/api/v1/attempts/att_2/summary":        `{"present":true,"caches":[]}`,
		"/api/v1/attempts/att_2/steps":          `{"present":true,"steps":[{"id":"unit"}]}`,
		"/api/v1/tenants/acme/repos/app/runs":   `{"runs":[{"id":"run_a"}]}`,
		"/api/v1/tenants/acme/repos/app/flakes": `{"tests":[]}`,
		"/api/v1/runs":                          `{"runs":[{"id":"run_b"}]}`,
	}}
}

func TestRunBringsEveryPart(t *testing.T) {
	front := serve(t, aRun(), "")
	status, body, header := ask(t, front.URL+"/run/"+runName+"/summary", nil)
	equal(t, "status", status, 200)
	equal(t, "cache", header.Get("Cache-Control"), "private, no-store")
	equal(t, "artifact", dig(t, body, "artifacts", "value", "artifacts", 0, "id"), "a")
	equal(t, "summary", dig(t, body, "summaries", "value", "jobs", 0, "name"), "test")
	equal(t, "steps", len(dig(t, body, "steps").([]any)), 1)
	equal(t, "step", dig(t, body, "steps", 0, "part", "value", "steps", 0, "id"), "unit")
	equal(t, "failed job", dig(t, body, "steps", 0, "name"), "test")
	equal(t, "recent", dig(t, body, "recent", "value", "runs", 0, "id"), "run_a")
	equal(t, "passed", dig(t, body, "passed", "value", "runs", 0, "id"), "run_b")
	equal(t, "flaky", dig(t, body, "flaky", "ok"), true)
	equal(t, "caches", len(dig(t, body, "caches").([]any)), 2)
}

func TestTheRunsBesideItAreOfItsPullRequestBranchOrRepository(t *testing.T) {
	for ref, want := range map[string]string{`"ref":"refs/heads/a&b","pr":7`: "pr=7", `"ref":"refs/heads/a&b","pr":null`: "ref=refs%2Fheads%2Fa%26b", `"ref":null,"pr":null`: ""} {
		c := aRun()
		path := "/api/v1/runs/" + runName
		c.answers[path] = strings.Replace(c.answers[path], `"ref":"refs/heads/main","pr":7`, ref, 1)
		ask(t, serve(t, c, "").URL+"/run/"+runName+"/summary", nil)
		for _, r := range c.requests {
			if r.URL.Path == "/api/v1/tenants/acme/repos/app/runs" && !strings.HasSuffix(r.URL.RawQuery, want) {
				t.Errorf("%s asked for %s", ref, r.URL.RawQuery)
			}
			if r.URL.Path == "/api/v1/runs" && (want == "" || r.URL.Query().Get("branch") != "a&b" || r.URL.Query().Get("repository") != "acme/app") {
				t.Errorf("%s asked for %s", ref, r.URL.RawQuery)
			}
		}
	}
}

func TestAPartThatFailsSaysSoAndLeavesTheOthers(t *testing.T) {
	c := aRun()
	c.broken["/api/v1/runs/"+runName+"/artifacts"] = 500
	c.broken["/api/v1/attempts/att_2/steps"] = 503
	front := serve(t, c, "")
	status, body, _ := ask(t, front.URL+"/run/"+runName+"/summary", nil)
	equal(t, "status", status, 200)
	equal(t, "artifacts", dig(t, body, "artifacts", "ok"), false)
	equal(t, "artifacts status", dig(t, body, "artifacts", "error", "status"), 500)
	equal(t, "message", dig(t, body, "artifacts", "error", "message"), "the store is unavailable")
	equal(t, "steps", dig(t, body, "steps", 0, "part", "error", "status"), 503)
	equal(t, "recent", dig(t, body, "recent", "ok"), true)
}

func TestTheControllersRefusalIsPassedOn(t *testing.T) {
	c := aRun()
	c.broken["/api/v1/runs/"+runName] = 401
	front := serve(t, c, "")
	status, _, _ := ask(t, front.URL+"/run/"+runName+"/summary", nil)
	equal(t, "status", status, 401)

	status, body, _ := ask(t, front.URL+"/run/run_019b4c7e-0009-7000-8000-000000000000/summary", nil)
	equal(t, "unknown run", status, 404)
	equal(t, "code", body["code"], "not_found")
}

func TestNothingIsAskedWithoutASessionOrForAStrangeId(t *testing.T) {
	c := aRun()
	front := serve(t, c, "")
	status, _, _ := ask(t, front.URL+"/run/"+runName+"/summary", http.Header{"Cookie": {"other=1"}})
	equal(t, "no session", status, 401)
	status, _, _ = ask(t, front.URL+"/run/run_..%2F..%2Fme/summary", nil)
	equal(t, "strange id", status, 404)
	equal(t, "reads", len(c.requests), 0)
}

func TestOnlyTheSessionAndATrustedAddressAreForwarded(t *testing.T) {
	c := aRun()
	front := serve(t, c, "X-Real-Client")
	ask(t, front.URL+"/run/"+runName+"/summary", http.Header{
		"Cookie":          {sessionCookie + "=secret; other=1"},
		"X-Real-Client":   {"10.0.0.1, 203.0.113.9"},
		"X-Forwarded-For": {"198.51.100.1"},
		"Authorization":   {"Bearer x"},
	})
	for _, r := range c.requests {
		equal(t, "cookie", r.Header.Get("Cookie"), sessionCookie+"=secret")
		equal(t, "address", r.Header.Values("X-Forwarded-For"), []string{"203.0.113.9"})
		equal(t, "authorization", r.Header.Get("Authorization"), "")
	}

	c = aRun()
	ask(t, serve(t, c, "").URL+"/run/"+runName+"/summary", http.Header{"Cookie": {sessionCookie + "=secret"}, "X-Forwarded-For": {"198.51.100.1"}})
	equal(t, "untrusted address", c.requests[0].Header.Get("X-Forwarded-For"), "")
}

func TestAnUnreachableOrOversizedControllerIsAFault(t *testing.T) {
	server := New("http://127.0.0.1:1", "")
	recorder := httptest.NewRecorder()
	request := httptest.NewRequest(http.MethodGet, "/run/"+runName+"/summary", nil)
	request.SetPathValue("id", runName)
	request.Header.Set("Cookie", sessionCookie+"=secret")
	server.Details(recorder, request)
	equal(t, "unreachable", recorder.Code, 502)

	c := aRun()
	c.answers["/api/v1/runs/"+runName+"/artifacts"] = `"` + strings.Repeat("x", maxBody) + `"`
	_, body, _ := ask(t, serve(t, c, "").URL+"/run/"+runName+"/summary", nil)
	equal(t, "oversized", dig(t, body, "artifacts", "error", "code"), "too_large")
}

func TestARunOfManyJobsIsBounded(t *testing.T) {
	c := &controller{delay: 2 * time.Millisecond, broken: map[string]int{}, answers: map[string]string{}}
	var jobs []string
	for i := range 60 {
		jobs = append(jobs, fmt.Sprintf(`{"id":"job_%d","name":"j%d","state":"failed","terminal":true,"attempt":"att_%d"}`, i, i, i))
	}
	c.answers["/api/v1/runs/"+runName] = `{"jobs":[` + strings.Join(jobs, ",") + `]}`
	_, body, _ := ask(t, serve(t, c, "").URL+"/run/"+runName+"/summary", nil)
	equal(t, "steps", len(body["steps"].([]any)), maxSteps)
	equal(t, "flaky", body["flaky"], nil)
	equal(t, "passed", body["passed"], nil)
	equal(t, "caches", len(body["caches"].([]any)), maxCaches)
	equal(t, "reads", len(c.requests), 3+maxSteps+maxCaches)
	if top := c.top.Load(); top > readsAtOnce {
		t.Errorf("%d reads at once, at most %d are allowed", top, readsAtOnce)
	}
}

func TestOneSessionLeavesASlotToTheOthers(t *testing.T) {
	slots := newShares(readsAtOnce)
	stalled, stop := context.WithCancel(t.Context())
	var asked sync.WaitGroup
	held := make(chan struct{}, 3*readsAtOnce)
	for range 3 * readsAtOnce {
		asked.Go(func() {
			if _, err := slots.take(stalled, "a"); err == nil {
				held <- struct{}{}
			}
		})
	}
	for range readsAtOnce - 1 {
		<-held
	}
	short, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	giveBack, err := slots.take(short, "b")
	if err != nil {
		t.Fatal("another session waits for the one that took every slot")
	}
	giveBack()
	stop()
	asked.Wait()
	equal(t, "more slots of one session", len(held), 0)
	equal(t, "sessions kept", len(slots.sessions), 1)
}
