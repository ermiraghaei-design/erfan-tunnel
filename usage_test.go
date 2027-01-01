package main

import (
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
)

func TestSharedQuotaAndPrivateSubscription(t *testing.T) {
	n := newNode(config{Role: "iran", Port: 14563})
	dir := t.TempDir()
	b := n.usage
	if err := b.load(dir); err != nil {
		t.Fatal(err)
	}
	group := groupInput{Name: "Test", Ports: []int{8080, 443, 85}, Limit: 1000}
	allowed := map[int]bool{8080: true, 443: true, 85: true}
	if err := b.saveGroup(group, false, allowed); err != nil {
		t.Fatal(err)
	}
	id := b.owners[85]
	original := b.Groups[id].Token
	if err := b.saveGroup(group, false, allowed); err == nil {
		t.Fatal("duplicate ownership")
	}
	var wg sync.WaitGroup
	for i := 0; i < 60; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			m := meter{book: b, port: group.Ports[i%3]}
			m.write(make([]byte, 80), i%2 == 0, false, func(data []byte) (int, error) { return len(data), nil })
		}(i)
	}
	wg.Wait()
	if b.Groups[id].Used != 1000 {
		t.Fatal("shared cap failed")
	}
	if count, err := (meter{book: b, port: 85}).write([]byte("next"), true, true, func(b []byte) (int, error) { return len(b), nil }); count != 0 || err != errQuota {
		t.Fatal("datagram passed limit")
	}
	if err := b.flush(); err != nil {
		t.Fatal(err)
	}
	n.usage = newUsageBook()
	if err := n.usage.load(dir); err != nil {
		t.Fatal(err)
	}
	h := newHandler(n)
	get := func(key string) *httptest.ResponseRecorder {
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest("GET", "https://example.test/sub/"+key+"/data", nil))
		return rec
	}
	res := get(original)
	if res.Code != 200 || !strings.Contains(res.Body.String(), `"remaining":0`) || strings.Contains(res.Body.String(), original) {
		t.Fatal("wrong public report")
	}
	group.ID = id
	group.Rotate = true
	if err := n.usage.saveGroup(group, false, allowed); err != nil {
		t.Fatal(err)
	}
	if get(original).Code != 404 || get(n.usage.Groups[id].Token).Code != 200 {
		t.Fatal("rotation failed")
	}
	if n.usage.Groups[id].Used != 1000 {
		t.Fatal("editing lost historical usage")
	}
}
