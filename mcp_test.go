package main

import (
	"encoding/json"
	"testing"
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
	for _, method := range []string{"initialize", "ping", "tools/list", "tools/call"} {
		b, _ := json.Marshal(object{"jsonrpc": "2.0", "id": 1, "method": method, "params": object{"name": "vault_list", "arguments": object{}}})
		res := f.rpc(b)
		if res["result"] == nil {
			t.Fatal(method)
		}
	}
	if len(f.jobs) != 1 || len(tools()) != 4 {
		t.Fatal("tool dispatch")
	}
}
