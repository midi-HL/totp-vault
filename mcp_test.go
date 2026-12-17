package main

import (
	"encoding/json"
	"sync"
	"testing"
)

func mcpTool(f *fixture, name string, args object) (object, error) {
	b, _ := json.Marshal(args)
	return f.call(call{"vault_" + name, b})
}

func sessionForTest(f *fixture) string {
	f.t.Helper()
	a := f.do(request{Op: "login"})
	token, ok := a["session"].(string)
	if !ok || len(token) != 32 {
		f.t.Fatal("login did not create a session")
	}
	return token
}

func TestMCPRequestsShownAndApprovedInWebSession(t *testing.T) {
	f := bound(t)
	add, err := mcpTool(f, "add", object{"name": "Example", "url": "https://example.test", "username": "demo", "password": "fake-only", "purpose": "填写用户要求的测试站点登录信息"})
	if err != nil {
		t.Fatal(err)
	}
	if add["reference"] != nil {
		t.Fatal("MCP must not require users to copy a request number")
	}
	ticket := add["ticket"].(string)
	if result, err := f.collect(ticket); err != nil || result["pending"] != true {
		t.Fatal("request should wait for the user")
	}
	if _, err := f.run(request{Op: "requests"}); err != errSession {
		t.Fatalf("requests without a session: %v", err)
	}
	session := sessionForTest(f)
	q := request{Op: "requests", Session: session}
	pending := f.must(q)["items"].([]object)
	if len(pending) != 1 || pending[0]["purpose"] != "填写用户要求的测试站点登录信息" || pending[0]["summary"] != "请求新增账号记录「Example」" {
		t.Fatalf("request preview: %#v", pending)
	}
	if _, err := f.run(request{Op: "allow", ID: pending[0]["id"].(string)}); err != errSession {
		t.Fatal("allow must require a web session")
	}
	f.must(request{Op: "allow", ID: pending[0]["id"].(string), Session: session})
	added, err := f.collect(ticket)
	if err != nil || added["id"] == nil {
		t.Fatalf("approved collect: %#v %v", added, err)
	}
	id := added["id"].(string)
	all, err := mcpTool(f, "get_all", object{"purpose": "按用户要求展示密码库中的全部登录"})
	if err != nil {
		t.Fatal(err)
	}
	requests := f.must(request{Op: "requests", Session: session})["items"].([]object)
	if requests[0]["summary"] != "请求查看全部 1 条记录的账号与密码" || requests[0]["purpose"] != "按用户要求展示密码库中的全部登录" {
		t.Fatalf("all-record request: %#v", requests)
	}
	accounts := requests[0]["accounts"].([]object)
	if len(accounts) != 1 || accounts[0]["name"] != "Example" || accounts[0]["username"] != "demo" {
		t.Fatalf("all-record account preview: %#v", accounts)
	}
	// A complete-vault request is tied to the account scope displayed at request
	// time. A subsequently added account must not silently enter the approval.
	lateID := f.must(request{Op: "add", Record: record{"Late", "https://late.example", "late", "fake-only", ""}, Session: session})["id"].(string)
	f.must(request{Op: "allow", ID: requests[0]["id"].(string), Session: session})
	out, err := f.collect(all["ticket"].(string))
	if err != nil {
		t.Fatal(err)
	}
	items := out["items"].([]object)
	if len(items) != 1 || items[0]["id"] != id || items[0]["id"] == lateID || items[0]["record"].(record).Password != "fake-only" {
		t.Fatalf("all records: %#v", out)
	}
}

func TestMCPDefersAccountDecryptionUntilWebQueueRead(t *testing.T) {
	f := bound(t)
	id := token()
	f.s.Items = append(f.s.Items, sealed{ID: id, Data: []byte("invalid ciphertext")})
	queued, err := mcpTool(f, "get_all", object{"purpose": "Check that approval is required before reading"})
	if err != nil {
		t.Fatalf("MCP scheduling decrypted the vault: %v", err)
	}
	if len(f.jobs) != 1 {
		t.Fatalf("queued jobs = %d, want 1", len(f.jobs))
	}
	for _, j := range f.jobs {
		if j.previewReady || j.accounts != nil || j.versions != nil {
			t.Fatal("MCP scheduling generated a decrypted preview before web authorization")
		}
	}
	if result, err := f.collect(queued["ticket"].(string)); err != nil || result["pending"] != true {
		t.Fatalf("unapproved request should remain pending: %#v %v", result, err)
	}
	if _, err := f.run(request{Op: "requests"}); err != errSession {
		t.Fatalf("unauthenticated queue read = %v, want errSession", err)
	}
	if _, err := f.run(request{Op: "requests", Session: sessionForTest(f)}); err != errStorage {
		t.Fatalf("authenticated preview of damaged ciphertext = %v, want errStorage", err)
	}
}

func TestMCPApprovalRejectsChangedAccountPreview(t *testing.T) {
	f := bound(t)
	added := f.do(request{Op: "add", Record: sample})
	id := added["id"].(string)
	requestResult, err := mcpTool(f, "get_all", object{"purpose": "Read the displayed test account"})
	if err != nil {
		t.Fatal(err)
	}
	session := sessionForTest(f)
	pending := f.must(request{Op: "requests", Session: session})["items"].([]object)
	if len(pending) != 1 || pending[0]["stale"] != false {
		t.Fatalf("expected a current preview: %#v", pending)
	}
	changed := sample
	changed.Password = "changed-after-preview"
	f.must(request{Op: "update", ID: id, Record: changed, Session: session})
	if _, err := f.run(request{Op: "allow", ID: pending[0]["id"].(string), Session: session}); err != errChanged {
		t.Fatalf("approval of changed preview = %v, want errChanged", err)
	}
	result, err := f.collect(requestResult["ticket"].(string))
	if err != nil || result["status"] != "stale" {
		t.Fatalf("stale approval result = %#v, %v", result, err)
	}
}

func TestMCPListPreviewPinsVisibleAccounts(t *testing.T) {
	f := bound(t)
	first := f.do(request{Op: "add", Record: sample})
	queued, err := mcpTool(f, "list", object{"purpose": "Read the existing account list"})
	if err != nil {
		t.Fatal(err)
	}
	session := sessionForTest(f)
	pending := f.must(request{Op: "requests", Session: session})["items"].([]object)
	accounts := pending[0]["accounts"].([]object)
	if len(accounts) != 1 || accounts[0]["name"] != sample.Name || accounts[0]["username"] != sample.Username {
		t.Fatalf("list preview did not identify requested accounts: %#v", pending[0])
	}
	late := record{"Later", "https://later.example", "later-user", "fake-only", ""}
	f.must(request{Op: "add", Record: late, Session: session})
	f.must(request{Op: "allow", ID: pending[0]["id"].(string), Session: session})
	result, err := f.collect(queued["ticket"].(string))
	if err != nil {
		t.Fatal(err)
	}
	items := result["items"].([]object)
	if len(items) != 1 || items[0]["id"] != first["id"] {
		t.Fatalf("list approval included an account outside its preview: %#v", result)
	}
}

func TestMCPDenyAndAsk(t *testing.T) {
	f := bound(t)
	session := sessionForTest(f)
	for _, decision := range []struct{ op, response, want string }{{"deny", "", "denied"}, {"ask", "Which account do you mean?", "question"}} {
		req, err := mcpTool(f, "list", object{"purpose": "Read records for this task"})
		if err != nil {
			t.Fatal(err)
		}
		id := f.must(request{Op: "requests", Session: session})["items"].([]object)[0]["id"].(string)
		q := request{Op: decision.op, ID: id, Response: decision.response, Session: session}
		if decision.op == "deny" {
			q.Response = ""
		}
		f.must(q)
		out, err := f.collect(req["ticket"].(string))
		if err != nil {
			t.Fatal(err)
		}
		if out["status"] != decision.want {
			t.Fatalf("decision result: %#v", out)
		}
		if decision.op == "ask" && out["message"] != decision.response {
			t.Fatalf("ask message: %#v", out)
		}
	}
}

func TestMCPValidationAndToolDiscovery(t *testing.T) {
	f := bound(t)
	for _, tc := range []struct {
		name string
		args object
		ok   bool
	}{
		{"list", object{"purpose": "必要时查看站点名称"}, true},
		{"list", object{}, false},
		{"get", object{"id": "bad", "purpose": "look"}, false},
		{"get_all", object{"purpose": "Requested by user"}, true},
		{"add", object{"name": "n", "password": "p", "purpose": "test"}, true},
		{"add", object{"name": "n", "password": "p"}, false},
		{"export", object{}, false},
		{"list", object{"purpose": "x", "code": "123456"}, false},
	} {
		_, err := mcpTool(f, tc.name, tc.args)
		if (err == nil) != tc.ok {
			t.Errorf("%s %#v: err=%v", tc.name, tc.args, err)
		}
	}
	rpc := func(method string, params object) object {
		t.Helper()
		b, _ := json.Marshal(object{"jsonrpc": "2.0", "id": method, "method": method, "params": params})
		res := f.rpc(b)
		if res["result"] == nil || string(res["id"].(json.RawMessage)) != "\""+method+"\"" {
			t.Fatal(method)
		}
		return res["result"].(object)
	}
	const protocol = "2025-11-25"
	init := rpc("initialize", object{"protocolVersion": protocol, "capabilities": object{}, "clientInfo": object{"name": "test", "version": "1"}})
	if init["protocolVersion"] != protocol {
		t.Fatal("protocol negotiation")
	}
	if f.rpc([]byte(`{"jsonrpc":"2.0","method":"notifications/initialized"}`)) != nil {
		t.Fatal("notification response")
	}
	if len(rpc("tools/list", object{})["tools"].([]object)) != 5 {
		t.Fatal("tool discovery")
	}
}

func TestMCPProtocolErrors(t *testing.T) {
	f := bound(t)
	for _, tc := range []struct {
		body string
		code int
	}{{`{`, -32700}, {`[]`, -32600}, {`{"jsonrpc":"2.0","id":null,"method":"ping"}`, -32600}, {`{"jsonrpc":"2.0","id":{},"method":"ping"}`, -32600}, {`{"jsonrpc":"2.0","id":1,"method":"other"}`, -32601}, {`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}`, -32602}, {`{"jsonrpc":"2.0","id":1,"method":"tools/list","params":null}`, -32602}, {`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{}}`, -32602}} {
		res := f.rpc([]byte(tc.body))
		if e, ok := res["error"].(object); !ok || e["code"] != tc.code {
			t.Errorf("unexpected response: %s", tc.body)
		}
	}
	if _, err := f.call(call{"vault_list", json.RawMessage("null")}); err != errInput {
		t.Fatal("null tool arguments")
	}
	if len(f.jobs) != 0 {
		t.Fatal("invalid request scheduled a job")
	}
}

func TestMCPDeadlinesAndCollection(t *testing.T) {
	f := bound(t)
	var ticket string
	for range 16 {
		a, err := mcpTool(f, "list", object{"purpose": "review all account names"})
		if err != nil {
			t.Fatal(err)
		}
		ticket = a["ticket"].(string)
	}
	if _, err := mcpTool(f, "list", object{"purpose": "overflow"}); err == nil {
		t.Fatal("queue over capacity")
	}
	f.sec += 120
	if _, err := mcpTool(f, "list", object{"purpose": "expired jobs should not block"}); err != nil || len(f.jobs) != 1 {
		t.Fatal("expired jobs count toward queue")
	}
	if _, err := f.collect(ticket); err == nil {
		t.Fatal("expired ticket collected")
	}
}

func TestMCPConcurrentOneTimeCollection(t *testing.T) {
	f := bound(t)
	a, err := mcpTool(f, "list", object{"purpose": "confirm one-time collection"})
	if err != nil {
		t.Fatal(err)
	}
	session := sessionForTest(f)
	id := f.must(request{Op: "requests", Session: session})["items"].([]object)[0]["id"].(string)
	f.must(request{Op: "allow", ID: id, Session: session})
	ticket := a["ticket"].(string)
	results := make(chan error, 8)
	var group sync.WaitGroup
	for range cap(results) {
		group.Add(1)
		go func() { defer group.Done(); _, err := f.collect(ticket); results <- err }()
	}
	group.Wait()
	close(results)
	success := 0
	for err := range results {
		if err == nil {
			success++
		} else if err != errPending {
			t.Fatal(err)
		}
	}
	if success != 1 {
		t.Fatalf("expected one collection, got %d", success)
	}
}
