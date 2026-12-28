package aggregate

import (
	"net/http"
	"strings"
	"testing"
)

func TestEveryWorkerAnswersForItself(t *testing.T) {
	upstream := &controller{
		answers: map[string]string{"/api/v1/workers/a/jobs": `{"jobs":[]}`, "/api/v1/workers/b/jobs": `{"jobs":[]}`},
		broken:  map[string]int{"/api/v1/workers/b/jobs": http.StatusInternalServerError},
	}
	front := serve(t, upstream, "")
	_, all, _ := ask(t, front.URL+"/workers?of=a&of=b", nil)
	workers := all["workers"].([]any)
	value(t, workers[0])
	if b := workers[1].(map[string]any); len(workers) != 2 || b["worker"] != "b" || b["ok"] != false {
		t.Errorf("workers: %v", workers)
	}

	upstream.requests = nil
	status, refused, _ := ask(t, front.URL+"/workers?of=x"+strings.Repeat("&of=x", maxWorkers), nil)
	if status != http.StatusBadRequest || refused["code"] != "too_many_workers" || len(upstream.requests) != 0 {
		t.Errorf("%d %v after %d reads", status, refused, len(upstream.requests))
	}
}
