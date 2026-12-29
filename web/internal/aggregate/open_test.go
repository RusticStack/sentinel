package aggregate

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
)

const (
	jobA     = "job_019b4c7e-0000-7000-8000-00000000000a"
	jobB     = "job_019b4c7e-0000-7000-8000-00000000000b"
	attemptA = "att_019b4c7e-0000-7000-8000-00000000000a"
	attemptB = "att_019b4c7e-0000-7000-8000-00000000000b"
	attemptC = "att_019b4c7e-0000-7000-8000-00000000000c"
)

// logs answers like the controller for a log with one line of `width` letters in each of `frames` frames, a new step
// every hundred. Everything else is looked up in `answers`.
type logs struct {
	*controller
	frames, width int
	complete      bool
}

func (l *logs) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if !strings.HasSuffix(r.URL.Path, "/logs") {
		l.controller.ServeHTTP(w, r)
		return
	}
	query := r.URL.Query()
	number := func(name string) int { n, _ := strconv.Atoi(query.Get(name)); return n }
	after, step, seek := number("after"), -1, ""
	if query.Has("line") {
		after = min(number("line"), l.frames+1) - 1
		if number("line") > l.frames {
			after = l.frames
		}
		seek = fmt.Sprintf(`,"seek":{"after":%d}`, after)
	}
	if query.Has("step") {
		step = number("step")
	}
	var frames []string
	next := "null"
	for seq := after + 1; seq <= l.frames; seq++ {
		if at := (seq - 1) / 100; step >= 0 && at != step {
			continue
		}
		if len(frames) == number("limit") {
			next = strconv.Itoa(seq - 1)
			break
		}
		frames = append(frames, fmt.Sprintf(`{"seq":%d,"step":%d,"stream":"stdout","text":"%s\n"}`, seq, (seq-1)/100, strings.Repeat("x", l.width)))
	}
	fmt.Fprintf(w, `{"attempt":"a","first_line":%d,"frames":[%s],"complete":%t,"gaps":[],"next_after":%s,"step_done":false%s}`, after+1, strings.Join(frames, ","), l.complete, next, seek)
}

func opens(t *testing.T, state string, finished bool, jobs string, query string, frames int) (int, map[string]any) {
	t.Helper()
	run := "/api/v1/runs/" + runName
	l := &logs{frames: frames, width: 999, complete: finished, controller: &controller{broken: map[string]int{}, answers: map[string]string{
		run + "/wait":     fmt.Sprintf(`{"version":"1","finished":%t,"run":{"state":"%s","jobs":[%s]}}`, finished, state, jobs),
		run + "/pipeline": `{"jobs":[{"name":"a","needs":[],"services":[{"name":"postgres","env":{"A":"secret script"}}],"steps":[{"id":"install","timeout_secs":5,"run":"secret script"},{"id":"test","timeout_secs":5},{"id":"report","timeout_secs":5}]}]}`,
		"/api/v1/attempts/" + attemptA + "/steps":        `{"present":true,"services_ended":["postgres"],"finalizer":{"outcome":"failed","duration_ns":3,"annotation":"finalizer exited with 3"},"steps":[{"index":0,"id":"install","outcome":"allowed_failure","allowed":"timed_out","duration_ns":7},{"index":1,"id":"test","outcome":"failed","exit_code":101}]}`,
		"/api/v1/attempts/" + attemptA + "/failure":      `{"reports":[{"report":{"diagnostics":[{"severity":"error","message":"no\nmore","source":{"path":"a.rs","line":3},"evidence":[{"start":{"sequence":150}}]},{"severity":"warning","message":"unused"}]}}]}`,
		"/api/v1/attempts/" + attemptC + "/failure":      `{"run":"` + runName + `","job":"` + jobA + `","reports":[]}`,
		"/api/v1/attempts/" + attemptA + "/logs/outline": `{"complete":true,"points":[[1,1,10,1000,0]]}`,
	}}}
	upstream := httptest.NewServer(l)
	defer upstream.Close()
	mux := http.NewServeMux()
	mux.HandleFunc("GET /run/{id}", New(upstream.URL, "").Run)
	front := httptest.NewServer(mux)
	defer front.Close()
	status, body, _ := ask(t, front.URL+"/run/"+runName+query, nil)
	return status, body
}

func aJob(id, name, state, attempt, more string) string {
	terminal := strings.Contains("passed failed allowed_failure timed_out infra_failed canceled skipped", state)
	said, _ := json.Marshal(attempt)
	if attempt == "" {
		said = []byte("null")
	}
	return fmt.Sprintf(`{"id":"%s","name":"%s","state":"%s","terminal":%t,"attempt":%s%s}`, id, name, state, terminal, said, more)
}

func TestARunOpensAtWhatSomebodyComesFor(t *testing.T) {
	leased := func(ms int) string { return fmt.Sprintf(`,"timestamps":{"leased_ms":%d}`, ms) }
	for _, each := range []struct {
		what, state string
		finished    bool
		jobs        []string
		want        any
	}{
		{"the first that failed", "failed", true, []string{aJob(jobA, "a", "passed", attemptA, ""), aJob(jobB, "b", "failed", attemptB, "")}, jobB},
		{"a failure of the change before one of the machine", "failed", true, []string{aJob(jobA, "a", "infra_failed", attemptA, ""), aJob(jobB, "b", "timed_out", attemptB, "")}, jobB},
		{"the machine's failure without another", "infra_failed", true, []string{aJob(jobB, "b", "passed", attemptB, ""), aJob(jobA, "a", "infra_failed", "", "")}, jobA},
		{"a failure before one that is allowed", "failed", true, []string{aJob(jobA, "a", "allowed_failure", attemptA, ""), aJob(jobB, "b", "infra_failed", attemptB, "")}, jobB},
		{"an allowed failure without another", "allowed_failure", true, []string{aJob(jobA, "a", "passed", attemptA, ""), aJob(jobB, "b", "allowed_failure", attemptB, "")}, jobB},
		{"the job that has run the longest", "active", false, []string{aJob(jobA, "a", "running", attemptA, leased(9)), aJob(jobB, "b", "running", attemptB, leased(5))}, jobB},
		{"what runs, although one has failed", "active", false, []string{aJob(jobA, "a", "failed", attemptA, leased(1)), aJob(jobB, "b", "preparing", attemptB, leased(5))}, jobB},
		{"the only job", "passed", true, []string{aJob(jobA, "a", "passed", attemptA, "")}, jobA},
		{"the only job, before it runs", "active", false, []string{aJob(jobA, "a", "queued", "", "")}, jobA},
		{"the summary", "passed", true, []string{aJob(jobA, "a", "passed", attemptA, ""), aJob(jobB, "b", "passed", attemptB, "")}, nil},
	} {
		status, body := opens(t, each.state, each.finished, strings.Join(each.jobs, ","), "", 5)
		equal(t, each.what, status, 200)
		if each.want == nil {
			equal(t, each.what, body["opened"], nil)
		} else {
			equal(t, each.what, dig(t, body, "opened", "job"), each.want)
		}
		equal(t, "the run", dig(t, body, "snapshot", "run", "state"), each.state)
	}
}

func TestAFailedJobOpensAtItsErrorWithTheLinesAroundIt(t *testing.T) {
	job := aJob(jobA, "a", "failed", attemptA, `,"failure":{"log_seq":150,"log_line":150,"end_line":180}`)
	_, body := opens(t, "failed", true, job, "", 300)
	opened := dig(t, body, "opened")
	equal(t, "goal", dig(t, opened, "goal"), map[string]any{"seq": 150, "row": 0})
	equal(t, "error", dig(t, opened, "error", "seq"), 150)
	equal(t, "open", dig(t, opened, "open"), []int{1})
	equal(t, "step", dig(t, opened, "given", "step"), 1)
	frames := dig(t, opened, "given", "page", "frames").([]any)
	// 12,000 letters before the line, and the same.
	equal(t, "first frame", dig(t, frames, 0, "seq"), 137)
	equal(t, "after", dig(t, opened, "given", "after"), 136)
	equal(t, "first line", dig(t, opened, "given", "page", "first_line"), 137)
	// 24,000 letters after the line, and the frame that always comes with it.
	last := dig(t, frames, len(frames)-1, "seq")
	equal(t, "last frame", last, 175)
	equal(t, "goes on after", dig(t, opened, "given", "page", "next_after"), last)
	equal(t, "steps", len(dig(t, opened, "steps").([]any)), 3)
	equal(t, "how it was allowed to fail", dig(t, opened, "steps", 0, "allowed"), "timed_out")
	equal(t, "exit code", dig(t, opened, "steps", 1, "exit_code"), 101)
	equal(t, "planned", dig(t, opened, "steps", 2, "id"), "report")
	equal(t, "ended early", dig(t, opened, "services_ended"), []string{"postgres"})
	equal(t, "beside it", dig(t, body, "pipeline", "value", "jobs", 0, "services"), []any{map[string]any{"name": "postgres"}})
	equal(t, "finalizer", dig(t, opened, "finalizer"), "finalizer exited with 3")
	equal(t, "found", dig(t, opened, "findings"), []any{map[string]any{"severity": "error", "message": "no", "place": "a.rs:3", "seq": 150}})
	if strings.Contains(fmt.Sprint(body), "secret script") {
		t.Error("the plan carries the scripts of its steps")
	}
}

func TestALogOpensWhereThereIsMostToSee(t *testing.T) {
	// Nothing states the error: where the step stopped.
	_, body := opens(t, "failed", true, aJob(jobA, "a", "failed", attemptA, `,"failure":{"end_line":180}`), "", 300)
	equal(t, "end of the step", dig(t, body, "opened", "goal", "seq"), 180)
	equal(t, "no error line", dig(t, body, "opened", "error"), nil)
	// It is still written: the end.
	_, body = opens(t, "active", false, aJob(jobA, "a", "running", attemptA, ""), "", 250)
	frames := dig(t, body, "opened", "given", "page", "frames").([]any)
	equal(t, "newest", dig(t, frames, len(frames)-1, "seq"), 250)
	equal(t, "no more", dig(t, body, "opened", "given", "page", "next_after"), nil)
	equal(t, "no goal", dig(t, body, "opened", "goal"), nil)
	// A line that was asked for comes before the error.
	_, body = opens(t, "failed", true, aJob(jobA, "a", "failed", attemptA, `,"failure":{"log_seq":150,"log_line":150}`), "?job="+jobA+"&seq=20&row=0", 300)
	equal(t, "asked", dig(t, body, "opened", "goal", "seq"), 20)
	equal(t, "still knows the error", dig(t, body, "opened", "error", "seq"), 150)
	// The step that failed comes with its first lines.
	_, body = opens(t, "failed", true, aJob(jobA, "a", "failed", attemptA, ""), "", 300)
	equal(t, "failed step", dig(t, body, "opened", "given", "page", "frames", 0, "seq"), 101)
	// Without a worker there is only the plan.
	_, body = opens(t, "active", false, aJob(jobA, "a", "queued", "", ""), "", 0)
	equal(t, "attempt", dig(t, body, "opened", "attempt"), nil)
	equal(t, "planned", len(dig(t, body, "opened", "steps").([]any)), 3)
}

func TestAJobAndAnAttemptAreNamed(t *testing.T) {
	jobs := aJob(jobA, "a", "passed", attemptA, "") + "," + aJob(jobB, "b", "failed", attemptB, "")
	_, body := opens(t, "failed", true, jobs, "?job="+jobA+"&view=job", 5)
	equal(t, "job", dig(t, body, "opened", "job"), jobA)
	equal(t, "nothing twice", body["snapshot"], nil)
	_, body = opens(t, "failed", true, jobs, "?view=summary", 5)
	equal(t, "summary", body["opened"], nil)
	_, body = opens(t, "failed", true, jobs, "?attempt="+attemptC, 5)
	equal(t, "job of an earlier attempt", dig(t, body, "opened", "job"), jobA)
	equal(t, "earlier", dig(t, body, "opened", "earlier"), true)
	for _, query := range []string{"?job=job_019b4c7e-0000-7000-8000-00000000000f", "?job=../me", "?attempt=../me", "?job=" + jobB + "&attempt=" + attemptC, "?attempt=att_019b4c7e-0000-7000-8000-00000000000f"} {
		status, _ := opens(t, "failed", true, jobs, query, 5)
		equal(t, query, status, 404)
	}
}

func TestOneFrameOfAnySizeIsSentWhole(t *testing.T) {
	line := int64(1)
	whole := cut(logPage{Frames: []frame{{Seq: 1, Text: strings.Repeat("y", 1e5)}}, FirstLine: &line}, 0, &spot{Seq: 1})
	equal(t, "frames", len(whole.Page.Frames), 1)
	equal(t, "none", len(cut(logPage{}, 10, &spot{Seq: 60}).Page.Frames), 0)
}
