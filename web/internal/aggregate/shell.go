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

type capacity struct {
	Workers int `json:"workers"`
	Offline int `json:"offline"`
	// Of the connected ones.
	BusyMillis int64 `json:"busy_millis"`
	AllMillis  int64 `json:"all_millis"`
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

type workers struct {
	Pools []struct {
		Workers []struct {
			ID        string `json:"id"`
			Connected bool   `json:"connected"`
			Held      amount `json:"held"`
			Capacity  amount `json:"capacity"`
		} `json:"workers"`
	} `json:"pools"`
}

type amount struct {
	CPUMillis int64 `json:"cpu_millis"`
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
	if len(a.organizations) > 0 && a.fault() == nil {
		ask("queue", func() {
			out.Waiting = new(count(each[queue](r, a, fmt.Sprintf("/api/v1/queue?limit=%d&tenant=", maxWaiting))))
		})
		ask("workers", func() { out.Capacity = new(sum(each[workers](r, a, "/api/v1/workers?tenant="))) })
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

func sum(answers []ofOrganization[workers]) Part[capacity] {
	// A worker of a shared pool is in the answer of every organization that may use it.
	seen := map[string]bool{}
	var all capacity
	for _, answer := range answers {
		if !answer.OK {
			return Part[capacity]{Error: answer.Error}
		}
		for _, pool := range answer.Value.Pools {
			for _, worker := range pool.Workers {
				if seen[worker.ID] {
					continue
				}
				seen[worker.ID] = true
				all.Workers++
				if !worker.Connected {
					all.Offline++
					continue
				}
				all.BusyMillis += worker.Held.CPUMillis
				all.AllMillis += worker.Capacity.CPUMillis
			}
		}
	}
	return Part[capacity]{OK: true, Value: all}
}
