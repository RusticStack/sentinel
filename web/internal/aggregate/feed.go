package aggregate

import (
	"cmp"
	"net/http"
	"net/url"
	"slices"
	"sync"
)

const (
	maxRepositories = 40
	feedLength      = 50
)

type repository struct {
	ID   string `json:"id"`
	Name string `json:"name"`
}

type repositories struct {
	Repos []repository
	Next  string
}

// Pages of 100 repositories read per organization.
const maxPages = 20

// repositories reads an organization's repositories page by page until enough says to stop. What was read before a
// failure is returned with it.
func (r *reader) repositories(tenant string, enough func([]repository) bool) ([]repository, *Fault) {
	path := "/api/v1/tenants/" + segment(tenant) + "/repos"
	var all []repository
	after := ""
	for range maxPages {
		page, fault := decode[repositories](r, path+after)
		if fault != nil {
			return all, fault
		}
		all = append(all, page.Repos...)
		if page.Next == "" || enough(page.Repos) {
			return all, nil
		}
		after = "?after=" + url.QueryEscape(page.Next)
	}
	return all, &Fault{http.StatusBadGateway, "too_large", "There are more repositories than can be listed here."}
}

type listedRun struct {
	ID      string  `json:"id"`
	Sha     string  `json:"sha"`
	Created int64   `json:"created_ms"`
	State   string  `json:"state"`
	Trigger *string `json:"trigger"`
	Ref     *string `json:"ref"`
	PR      *uint64 `json:"pr"`
}

type runPage struct{ Runs []listedRun }

type feedRun struct {
	listedRun
	Tenant     string `json:"tenant"`
	Repository string `json:"repository"`
}

type place struct {
	Tenant string `json:"tenant"`
	Name   string `json:"name"`
}

type unread struct {
	Tenant     string  `json:"tenant"`
	Repository *string `json:"repository"`
	Error      *Fault  `json:"error"`
}

type feed struct {
	Runs         []feedRun `json:"runs"`
	Repositories []place   `json:"repositories"`
	Failed       []unread  `json:"failed"`
	Unread       int       `json:"unread"`
}

// Feed answers with the newest runs across the caller's repositories.
func (s *Server) Feed(w http.ResponseWriter, r *http.Request) {
	s.answer(w, r, (*reader).feed)
}

func (r *reader) feed() (any, *Fault) {
	list, fault := decode[struct{ Tenants []struct{ Slug string } }](r, "/api/v1/tenants")
	if fault != nil {
		return nil, fault
	}
	out := feed{Runs: []feedRun{}, Repositories: []place{}, Failed: []unread{}}
	var group sync.WaitGroup
	found := make([][]repository, len(list.Tenants))
	faults := make([]*Fault, len(list.Tenants))
	for i, tenant := range list.Tenants {
		group.Go(func() {
			found[i], faults[i] = r.repositories(tenant.Slug, func([]repository) bool { return false })
			// The controller lists them by id; which ones are read may not depend on that.
			slices.SortFunc(found[i], func(a, b repository) int { return cmp.Compare(a.Name, b.Name) })
		})
	}
	group.Wait()
	for i, tenant := range list.Tenants {
		if faults[i] != nil {
			out.Failed = append(out.Failed, unread{Tenant: tenant.Slug, Error: faults[i]})
		}
		for _, repo := range found[i] {
			out.Repositories = append(out.Repositories, place{tenant.Slug, repo.Name})
		}
	}

	read := out.Repositories[:min(len(out.Repositories), maxRepositories)]
	out.Unread = len(out.Repositories) - len(read)
	pages := make([]runPage, len(read))
	faults = make([]*Fault, len(read))
	for i, repo := range read {
		group.Go(func() {
			pages[i], faults[i] = decode[runPage](r, "/api/v1/tenants/"+segment(repo.Tenant)+"/repos/"+segment(repo.Name)+"/runs?limit=50")
		})
	}
	group.Wait()
	for i, repo := range read {
		if faults[i] != nil {
			out.Failed = append(out.Failed, unread{repo.Tenant, &read[i].Name, faults[i]})
		}
		for _, run := range pages[i].Runs {
			out.Runs = append(out.Runs, feedRun{run, repo.Tenant, repo.Name})
		}
	}
	// The id settles ties, so that a reload never reorders runs of the same millisecond.
	slices.SortFunc(out.Runs, func(a, b feedRun) int {
		return cmp.Or(cmp.Compare(b.Created, a.Created), cmp.Compare(b.ID, a.ID))
	})
	out.Runs = out.Runs[:min(len(out.Runs), feedLength)]
	return out, nil
}
