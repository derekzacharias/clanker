package api

import (
	"encoding/json"
	"fmt"
	"net/http"
	"sync"
	"testing"
)

func TestScanBatchDurableStatusCancelRetry(t *testing.T) {
	srv := fleetServer(t)
	ids := make([]string, 0, 3)
	for _, host := range []string{"batch-host-a", "batch-host-b", "batch-host-c"} {
		id, _ := enrollAgent(t, srv, host)
		ids = append(ids, id)
	}
	h := srv.Handler()
	body, _ := json.Marshal(map[string]any{"agent_ids": ids})
	rec := request(t, h, "POST", "/api/agents/scan-batch", string(body), dash())
	if rec.Code != http.StatusOK {
		t.Fatalf("batch = %d: %s", rec.Code, rec.Body.String())
	}
	var created struct {
		BatchID  string `json:"batch_id"`
		Accepted []struct {
			AgentID string `json:"agent_id"`
			TaskID  string `json:"task_id"`
			Created bool   `json:"created"`
		} `json:"accepted"`
		Created int `json:"created"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &created); err != nil {
		t.Fatal(err)
	}
	if created.BatchID == "" || created.Created != 3 || len(created.Accepted) != 3 {
		t.Fatalf("batch response = %+v", created)
	}
	taskIDs := make([]string, 0, 3)
	oldTaskIDs := map[string]bool{}
	for _, item := range created.Accepted {
		oldTaskIDs[item.TaskID] = true
		if !item.Created || item.TaskID == "" {
			t.Fatalf("accepted item = %+v", item)
		}
		taskIDs = append(taskIDs, item.TaskID)
	}

	// Durable batch status returns every item in one request.
	var status struct {
		BatchID   string `json:"batch_id"`
		Requested int    `json:"requested"`
		Items     []struct {
			AgentID string `json:"agent_id"`
			Host    string `json:"host"`
			TaskID  string `json:"task_id"`
			Status  string `json:"status"`
			Online  bool   `json:"online"`
		} `json:"items"`
	}
	dashGet(t, h, "/api/scan-batches/"+created.BatchID, &status)
	if status.BatchID != created.BatchID || status.Requested != 3 || len(status.Items) != 3 {
		t.Fatalf("batch status = %+v", status)
	}
	for i, item := range status.Items {
		if item.AgentID != ids[i] || item.TaskID != taskIDs[i] || item.Status != "queued" || item.Online {
			t.Fatalf("batch item %d = %+v", i, item)
		}
	}

	// Cancelling the batch withdraws every still-queued task, and repeating the
	// cancel is idempotent (zero tasks left to withdraw).
	rec = request(t, h, "POST", "/api/scan-batches/"+created.BatchID+"/cancel", "", dash())
	if rec.Code != http.StatusOK {
		t.Fatalf("cancel = %d: %s", rec.Code, rec.Body.String())
	}
	var cancelled struct {
		Cancelled int `json:"cancelled"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &cancelled); err != nil || cancelled.Cancelled != 3 {
		t.Fatalf("cancel response = %s err=%v", rec.Body.String(), err)
	}
	rec = request(t, h, "POST", "/api/scan-batches/"+created.BatchID+"/cancel", "", dash())
	var again struct {
		Cancelled int `json:"cancelled"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &again)
	if rec.Code != http.StatusOK || again.Cancelled != 0 {
		t.Fatalf("repeat cancel = %d %s", rec.Code, rec.Body.String())
	}

	// Retry queues a fresh durable batch for the failed/cancelled endpoints
	// without rewriting the old batch or task history.
	rec = request(t, h, "POST", "/api/scan-batches/"+created.BatchID+"/retry", "", dash())
	if rec.Code != http.StatusOK {
		t.Fatalf("retry = %d: %s", rec.Code, rec.Body.String())
	}
	var retry struct {
		BatchID  string `json:"batch_id"`
		Accepted []struct {
			AgentID string `json:"agent_id"`
			TaskID  string `json:"task_id"`
			Created bool   `json:"created"`
		} `json:"accepted"`
		Created int `json:"created"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &retry); err != nil {
		t.Fatal(err)
	}
	if retry.BatchID == "" || retry.BatchID == created.BatchID || retry.Created != 3 || len(retry.Accepted) != 3 {
		t.Fatalf("retry response = %+v", retry)
	}
	for _, item := range retry.Accepted {
		if item.TaskID == "" || oldTaskIDs[item.TaskID] {
			t.Fatalf("retry reused task id: %+v", item)
		}
	}
	// The original batch still records its cancelled tasks; retrying an
	// all-queued batch has nothing failed to retry.
	rec = request(t, h, "POST", "/api/scan-batches/"+retry.BatchID+"/retry", "", dash())
	if rec.Code != http.StatusConflict {
		t.Fatalf("retry all-queued = %d, want 409: %s", rec.Code, rec.Body.String())
	}
	rec = request(t, h, "GET", "/api/scan-batches/BATCH-nope", "", dash())
	if rec.Code != http.StatusNotFound {
		t.Fatalf("missing batch = %d, want 404", rec.Code)
	}
	// Batch polling and cancellation require dashboard authentication.
	if rec := request(t, h, "GET", "/api/scan-batches/"+created.BatchID, "", nil); rec.Code != http.StatusUnauthorized {
		t.Fatalf("unauthenticated batch status = %d, want 401", rec.Code)
	}
}

func TestDashboardReadsConcurrentWithBatchQueue(t *testing.T) {
	srv := fleetServer(t)
	ids := make([]string, 0, 100)
	for i := 0; i < 100; i++ {
		id, _ := enrollAgent(t, srv, fmt.Sprintf("concurrent-batch-%03d", i))
		ids = append(ids, id)
	}
	h := srv.Handler()
	var wg sync.WaitGroup
	errs := make(chan string, 64)
	start := make(chan struct{})
	for worker := 0; worker < 6; worker++ {
		wg.Add(1)
		go func(worker int) {
			defer wg.Done()
			<-start
			for i := 0; i < 8; i++ {
				path := []string{"/api/overview", "/api/assets", "/api/vulnerabilities?limit=50", "/api/scan-targets?page_size=25"}[i%4]
				rec := request(t, h, "GET", path, "", dash())
				if rec.Code != http.StatusOK {
					errs <- fmt.Sprintf("GET %s = %d: %s", path, rec.Code, rec.Body.String())
					return
				}
			}
		}(worker)
	}
	body, _ := json.Marshal(map[string]any{"agent_ids": ids})
	wg.Add(1)
	go func() {
		defer wg.Done()
		<-start
		rec := request(t, h, "POST", "/api/agents/scan-batch", string(body), dash())
		if rec.Code != http.StatusOK {
			errs <- fmt.Sprintf("POST scan-batch = %d: %s", rec.Code, rec.Body.String())
		}
	}()
	close(start)
	wg.Wait()
	close(errs)
	for e := range errs {
		t.Fatal(e)
	}
	var tasks int
	if err := srv.store.DB().QueryRow(`SELECT COUNT(*) FROM agent_tasks WHERE kind='scan'`).Scan(&tasks); err != nil {
		t.Fatal(err)
	}
	if tasks != len(ids) {
		t.Fatalf("tasks = %d, want %d", tasks, len(ids))
	}
}
