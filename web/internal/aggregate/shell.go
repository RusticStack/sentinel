package aggregate

import (
	"fmt"
	"net/http"
	"slices"
	"sync"
)

// standing is what the sidebar says. It is read again with every change, so it carries counts and not what is counted.
type standing struct {
	Running *Part[running] `json:"running,omitzero"`
	// Waiting jobs by the code of their reason. The interface knows which of them waiting will not end.
	Waiting      *Part[map[string]int] `json:"waiting,omitzero"`
	Capacity     *Part[capacity]       `json:"capacity,omitzero"`
	Repositories *Part[repositories]   `json:"repositories,omitzero"`
}

type running struct {
	Count int  `json:"count"`
	More  bool `json:"more"`
}

type repositories struct {
	Repositories []struct {
		Repository place   `json:"repository"`
		Branch     *string `json:"branch"`
		State      *string `json:"state"`
		UsualMs    *int64  `json:"usual_ms"`
	} `json:"repositories"`
	Total int `json:"total"`
}

type runPage struct {
	Runs []struct{} `json:"runs"`
	Next *string    `json:"next"`
}

type queue struct {
	Jobs []struct {
		Reason struct {
			Code string `json:"code"`
		} `json:"reason"`
	} `json:"jobs"`
}

// Shell answers with the parts of the sidebar that `of` names, by the topics of the controller's changes.
func (s *Server) Shell(w http.ResponseWriter, r *http.Request) {
	s.answer(w, r, func(read *reader) (any, *Fault) {
		return read.standing(read.asked(r.URL.Query())), nil
	})
}

func (r *reader) standing(a asked) (out standing) {
	var group sync.WaitGroup
	ask := func(topic string, read func()) {
		if slices.Contains(a.of, topic) {
			group.Go(read)
		}
	}
	ask("runs", func() {
		page := part[runPage](r, a.narrow("/api/v1/runs?state=active&limit=100"))
		out.Running = &Part[running]{page.OK, running{len(page.Value.Runs), page.Value.Next != nil}, page.Error}
	})
	ask("repositories", func() {
		out.Repositories = new(part[repositories](r, a.narrow(fmt.Sprintf("/api/v1/repositories/summary?limit=%d", inSidebar))))
	})
	// A number that leaves out an organization would be a wrong one.
	whole := len(a.organizations) > 0 && a.fault() == nil
	if whole {
		ask("queue", func() {
			out.Waiting = new(count(each[queue](r, a, fmt.Sprintf("/api/v1/queue?limit=%d&tenant=", maxWaiting))))
		})
	}
	switch {
	case a.platform:
		ask("workers", func() { out.Capacity = new(capacityOfAll(r.hosts())) })
	case whole:
		ask("workers", func() { out.Capacity = new(capacityOf(each[workers](r, a, "/api/v1/workers?tenant="))) })
	}
	group.Wait()
	return out
}

func count(queues []ofOrganization[queue]) Part[map[string]int] {
	codes := map[string]int{}
	for _, answer := range queues {
		if !answer.OK {
			return Part[map[string]int]{Error: answer.Error}
		}
		for _, job := range answer.Value.Jobs {
			codes[job.Reason.Code]++
		}
	}
	return Part[map[string]int]{OK: true, Value: codes}
}
