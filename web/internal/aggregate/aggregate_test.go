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
		run: `{"jobs":[
			{"id":"job_1","name":"lint","state":"passed","terminal":true,"attempt":"att_1"},
			{"id":"job_2","name":"test","state":"failed","terminal":true,"attempt":"att_2"},
			{"id":"job_3","name":"build","state":"running","terminal":false,"attempt":"att_3"},
			{"id":"job_4","name":"ship","state":"skipped","terminal":true,"attempt":null}]}`,
		run + "/pipeline":                `{"jobs":[{"name":"lint"}]}`,
		run + "/artifacts":               `{"artifacts":[{"id":"a"}]}`,
		"/api/v1/attempts/att_1/summary": `{"present":true,"caches":[]}`,
		"/api/v1/attempts/att_2/summary": `{"present":true,"caches":[]}`,
		"/api/v1/attempts/att_2/failure": `{"schema":"sentinel.failure/1"}`,
	}}
}

func TestRunBringsEveryPart(t *testing.T) {
	front := serve(t, aRun(), "")
	status, body, header := ask(t, front.URL+"/run/"+runName, nil)
	equal(t, "status", status, 200)
	equal(t, "cache", header.Get("Cache-Control"), "private, no-store")
	equal(t, "pipeline", dig(t, body, "pipeline", "value", "jobs", 0, "name"), "lint")
	equal(t, "artifact", dig(t, body, "artifacts", "value", "artifacts", 0, "id"), "a")
	equal(t, "failures", len(dig(t, body, "failures").([]any)), 1)
	equal(t, "failure", dig(t, body, "failures", 0, "failure", "value", "schema"), "sentinel.failure/1")
	equal(t, "failed job", dig(t, body, "failures", 0, "name"), "test")
	equal(t, "caches", len(dig(t, body, "caches").([]any)), 2)
}

func TestAPartThatFailsSaysSoAndLeavesTheOthers(t *testing.T) {
	c := aRun()
	c.broken["/api/v1/runs/"+runName+"/artifacts"] = 500
	c.broken["/api/v1/attempts/att_2/failure"] = 503
	front := serve(t, c, "")
	status, body, _ := ask(t, front.URL+"/run/"+runName, nil)
	equal(t, "status", status, 200)
	equal(t, "artifacts", dig(t, body, "artifacts", "ok"), false)
	equal(t, "artifacts status", dig(t, body, "artifacts", "error", "status"), 500)
	equal(t, "message", dig(t, body, "artifacts", "error", "message"), "the store is unavailable")
	equal(t, "failure", dig(t, body, "failures", 0, "failure", "error", "status"), 503)
	equal(t, "pipeline", dig(t, body, "pipeline", "ok"), true)
}

func TestTheControllersRefusalIsPassedOn(t *testing.T) {
	c := aRun()
	c.broken["/api/v1/runs/"+runName] = 401
	front := serve(t, c, "")
	status, _, _ := ask(t, front.URL+"/run/"+runName, nil)
	equal(t, "status", status, 401)

	status, body, _ := ask(t, front.URL+"/run/run_019b4c7e-0009-7000-8000-000000000000", nil)
	equal(t, "unknown run", status, 404)
	equal(t, "code", body["code"], "not_found")
}

func TestNothingIsAskedWithoutASessionOrForAStrangeId(t *testing.T) {
	c := aRun()
	front := serve(t, c, "")
	status, _, _ := ask(t, front.URL+"/run/"+runName, http.Header{"Cookie": {"other=1"}})
	equal(t, "no session", status, 401)
	status, _, _ = ask(t, front.URL+"/run/run_..%2F..%2Fme", nil)
	equal(t, "strange id", status, 404)
	equal(t, "reads", len(c.requests), 0)
}

func TestOnlyTheSessionAndATrustedAddressAreForwarded(t *testing.T) {
	c := aRun()
	front := serve(t, c, "X-Real-Client")
	ask(t, front.URL+"/run/"+runName, http.Header{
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
	ask(t, serve(t, c, "").URL+"/run/"+runName, http.Header{"Cookie": {sessionCookie + "=secret"}, "X-Forwarded-For": {"198.51.100.1"}})
	equal(t, "untrusted address", c.requests[0].Header.Get("X-Forwarded-For"), "")
}

func TestAnUnreachableOrOversizedControllerIsAFault(t *testing.T) {
	server := New("http://127.0.0.1:1", "")
	recorder := httptest.NewRecorder()
	request := httptest.NewRequest(http.MethodGet, "/run/"+runName, nil)
	request.SetPathValue("id", runName)
	request.Header.Set("Cookie", sessionCookie+"=secret")
	server.Run(recorder, request)
	equal(t, "unreachable", recorder.Code, 502)

	c := aRun()
	c.answers["/api/v1/runs/"+runName+"/pipeline"] = `"` + strings.Repeat("x", maxBody) + `"`
	_, body, _ := ask(t, serve(t, c, "").URL+"/run/"+runName, nil)
	equal(t, "oversized", dig(t, body, "pipeline", "error", "code"), "too_large")
}

func TestARunOfManyJobsIsBounded(t *testing.T) {
	c := &controller{delay: 2 * time.Millisecond, broken: map[string]int{}, answers: map[string]string{}}
	var jobs []string
	for i := range 60 {
		jobs = append(jobs, fmt.Sprintf(`{"id":"job_%d","name":"j%d","state":"failed","terminal":true,"attempt":"att_%d"}`, i, i, i))
	}
	c.answers["/api/v1/runs/"+runName] = `{"jobs":[` + strings.Join(jobs, ",") + `]}`
	_, body, _ := ask(t, serve(t, c, "").URL+"/run/"+runName, nil)
	equal(t, "failures", len(body["failures"].([]any)), maxFailures)
	equal(t, "omitted", body["omitted"], 60-maxFailures)
	equal(t, "caches", len(body["caches"].([]any)), maxCaches)
	equal(t, "reads", len(c.requests), 3+maxFailures+maxCaches)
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
