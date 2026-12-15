package main

import (
	"encoding/json"
	"sync"
	"testing"
	"time"
)

func TestMCPApproval(t *testing.T) {
	f := bound(t)
	tool := func(name string, args object) (object, error) {
		b, _ := json.Marshal(args)
		return f.call(call{"vault_" + name, b})
	}
	add, err := tool("add", object{"name": sample.Name, "password": sample.Password})
	if err != nil || len(f.s.Items) != 0 {
		t.Fatal("unapproved write")
	}
	ref := add["reference"].(string)
	ticket := add["ticket"].(string)
	if p, err := f.collect(ticket); err != nil || p["pending"] != true {
		t.Fatal("pending")
	}
	f.must(request{Op: "preview", ID: ref})
	f.sec += 30
	f.expect(request{Op: "approve", ID: ref, Code: "bad"}, errDenied)
	if len(f.s.Items) != 0 {
		t.Fatal("unapproved write")
	}
	f.must(request{Op: "approve", ID: ref, Code: f.current()})
	if len(f.s.Items) != 1 {
		t.Fatal("approved write")
	}
	a, err := tool("collect", object{"ticket": ticket})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.collect(ticket); err == nil {
		t.Fatal("collected twice")
	}
	id := a["id"].(string)
	get, err := tool("get", object{"id": id})
	if err != nil {
		t.Fatal(err)
	}
	ticket = get["ticket"].(string)
	ref = get["reference"].(string)
	f.expect(request{Op: "approve", ID: ref, Code: f.current()}, errUsed)
	f.do(request{Op: "approve", ID: ref})
	if _, err := f.collect(ref); err == nil {
		t.Fatal("reference collected")
	}
	plain, err := f.collect(ticket)
	if err != nil || plain["record"].(record).Password != sample.Password {
		t.Fatal("collection")
	}
	if _, err := tool("export", object{}); err == nil {
		t.Fatal("unknown tool")
	}
	if _, err := tool("list", object{"code": f.current()}); err == nil {
		t.Fatal("extra argument")
	}
	list, err := tool("list", object{})
	if err != nil {
		t.Fatal(err)
	}
	f.do(request{Op: "approve", ID: list["reference"].(string)})
	f.sec += 30
	if _, err := f.collect(list["ticket"].(string)); err == nil {
		t.Fatal("expired result")
	}
	list, _ = tool("list", object{})
	f.sec += 120
	f.expect(request{Op: "preview", ID: list["reference"].(string)}, errPending)
}
func TestMCPProtocol(t *testing.T) {
	f := bound(t)
	rpc := func(method string, params object) object {
		t.Helper()
		b, _ := json.Marshal(object{"jsonrpc": "2.0", "id": method, "method": method, "params": params})
		res := f.rpc(b)
		if res["result"] == nil || string(res["id"].(json.RawMessage)) != `"`+method+`"` {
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
		t.Fatal("notification must not receive a response")
	}
	rpc("ping", object{})
	if len(rpc("tools/list", object{})["tools"].([]object)) != 4 {
		t.Fatal("tool discovery")
	}
	out := rpc("tools/call", object{"name": "vault_list", "arguments": object{}})
	if len(f.jobs) != 1 || out["isError"] != false {
		t.Fatal("tool dispatch")
	}
}

func TestMCPInvalidRequests(t *testing.T) {
	f := bound(t)
	for _, tc := range []struct {
		body string
		code int
	}{
		{`{`, -32700},
		{`[]`, -32600},
		{`{"jsonrpc":"2.0","id":null,"method":"ping"}`, -32600},
		{`{"jsonrpc":"2.0","id":{},"method":"ping"}`, -32600},
		{`{"jsonrpc":"2.0","id":1,"method":"other"}`, -32601},
		{`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}`, -32602},
		{`{"jsonrpc":"2.0","id":1,"method":"tools/list","params":null}`, -32602},
		{`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{}}`, -32602},
	} {
		res := f.rpc([]byte(tc.body))
		if e, ok := res["error"].(object); !ok || e["code"] != tc.code {
			t.Errorf("unexpected response to %s", tc.body)
		}
	}
	if _, err := f.call(call{"vault_list", json.RawMessage("null")}); err != errInput {
		t.Fatal("null arguments")
	}
	if len(f.jobs) != 0 {
		t.Fatal("invalid request scheduled a job")
	}
}

func TestMCPDeadlineAndQueue(t *testing.T) {
	f := bound(t)
	var ref string
	for range 16 {
		a, err := f.call(call{Name: "vault_list"})
		if err != nil {
			t.Fatal(err)
		}
		ref = a["reference"].(string)
	}
	if _, err := f.call(call{Name: "vault_list"}); err == nil {
		t.Fatal("queue over capacity")
	}
	f.sec += 89
	preview := f.must(request{Op: "preview", ID: ref})
	if preview["remaining"] != 31 {
		t.Fatal("preview extended deadline")
	}
	if p, err := f.preview(ref, f.clock().Add(30*time.Second+time.Millisecond)); err != nil || p["remaining"] != 1 {
		t.Fatal("partial second should round up")
	}
	f.sec += 31
	f.expect(request{Op: "preview", ID: ref}, errPending)
	if _, err := f.call(call{Name: "vault_list"}); err != nil || len(f.jobs) != 1 {
		t.Fatal("expired jobs still count toward queue limit")
	}
}

func TestMCPConcurrentCollection(t *testing.T) {
	f := bound(t)
	a, err := f.call(call{Name: "vault_list"})
	if err != nil {
		t.Fatal(err)
	}
	f.do(request{Op: "approve", ID: a["reference"].(string)})
	ticket := a["ticket"].(string)
	results := make(chan error, 8)
	var group sync.WaitGroup
	for range cap(results) {
		group.Add(1)
		go func() {
			defer group.Done()
			_, err := f.collect(ticket)
			results <- err
		}()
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
