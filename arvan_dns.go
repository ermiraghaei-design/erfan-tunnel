package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"
)

const arvanDNSURL = "https://napi.arvancloud.ir/cdn/4.0/domains/"
const arvanCleanupFile = "panel-arvan-record.json"

// Remember the exact record created by the panel for cleanup after a restart.
// Manual TXT records and records in other zones remain under the user's control.
type arvanRecord struct {
	Zone string
	ID   string
}

type arvanDNS struct {
	base, zone, key string
	client          *http.Client
}

func newArvanDNS(zone, key string) arvanDNS {
	key = strings.TrimSpace(key)
	if !strings.HasPrefix(strings.ToLower(key), "apikey ") {
		key = "Apikey " + key
	}
	return arvanDNS{
		base: arvanDNSURL, zone: zone, key: key,
		client: &http.Client{Timeout: 20 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		}},
	}
}

func (a arvanDNS) request(ctx context.Context, method, id string, body []byte) (*http.Response, error) {
	path := a.base + url.PathEscape(a.zone) + "/dns-records"
	if id != "" {
		path += "/" + url.PathEscape(id)
	}
	req, err := http.NewRequestWithContext(ctx, method, path, bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", a.key)
	req.Header.Set("Accept", "application/json")
	if len(body) != 0 {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := a.client.Do(req)
	if err != nil {
		return nil, errors.New("ارتباط با API آروان‌کلاد برقرار نشد.")
	}
	if resp.StatusCode >= 200 && resp.StatusCode < 300 || method == http.MethodDelete && resp.StatusCode == 404 {
		return resp, nil
	}
	resp.Body.Close()
	return nil, fmt.Errorf("API آروان‌کلاد پاسخ HTTP %d داد.", resp.StatusCode)
}

func (a arvanDNS) createTXT(ctx context.Context, name, value string) (arvanRecord, error) {
	label, ok := strings.CutSuffix(name, "."+a.zone)
	if !ok || !strings.HasPrefix(label, "_acme-challenge") {
		return arvanRecord{}, errors.New("نام رکورد TXT در محدودهٔ زون آروان قرار ندارد.")
	}
	body, err := json.Marshal(map[string]any{
		"type": "txt", "name": label, "value": map[string]string{"text": value}, "ttl": 600,
		"cloud": false, "upstream_https": "default",
		"ip_filter_mode": map[string]string{"count": "single", "geo_filter": "none", "order": "none"},
	})
	if err != nil {
		return arvanRecord{}, err
	}
	resp, err := a.request(ctx, http.MethodPost, "", body)
	if err != nil {
		return arvanRecord{}, err
	}
	defer resp.Body.Close()
	var reply struct {
		Data struct{ ID string }
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 65536)).Decode(&reply); err != nil || reply.Data.ID == "" ||
		strings.ContainsAny(reply.Data.ID, "/\\.") {
		return arvanRecord{}, errors.New("شناسهٔ رکورد TXT از آروان دریافت نشد.")
	}
	return arvanRecord{Zone: a.zone, ID: reply.Data.ID}, nil
}

func (a arvanDNS) remove(ctx context.Context, record arvanRecord) error {
	if record.Zone != a.zone || record.ID == "" || strings.ContainsAny(record.ID, "/\\.") {
		return errors.New("شناسهٔ رکورد TXT معتبر نیست.")
	}
	resp, err := a.request(ctx, http.MethodDelete, record.ID, nil)
	if err == nil {
		resp.Body.Close()
	}
	return err
}

func (a arvanDNS) cleanup(dir string) {
	path := filepath.Join(dir, arvanCleanupFile)
	records, err := storedArvanRecords(path)
	if err != nil || len(records) == 0 {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()
	left := make([]arvanRecord, 0, len(records))
	for _, record := range records {
		if err := a.remove(ctx, record); err != nil {
			left = append(left, record)
			log.Printf("panel DNS cleanup: %v", err)
		}
	}
	if len(left) > 0 {
		if err := writeJSON(path, left); err != nil {
			log.Printf("panel DNS cleanup tracking: %v", err)
		}
	} else if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
		log.Printf("panel DNS cleanup tracking: %v", err)
	}
}

func storedArvanRecords(path string) ([]arvanRecord, error) {
	data, err := os.ReadFile(path)
	if os.IsNotExist(err) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var records []arvanRecord
	if err := json.Unmarshal(data, &records); err == nil {
		return records, nil
	}
	var previous arvanRecord
	if err := json.Unmarshal(data, &previous); err != nil {
		return nil, err
	}
	return []arvanRecord{previous}, nil
}

func dnsTXTExists(ctx context.Context, name, value string) bool {
	values, err := net.DefaultResolver.LookupTXT(ctx, name+".")
	return err == nil && slices.Contains(values, value)
}

func waitForDNSProof(ctx context.Context, proofs []dnsProof) error {
	poll, cancel := context.WithTimeout(ctx, 3*time.Minute)
	defer cancel()
	ticker := time.NewTicker(5 * time.Second)
	defer ticker.Stop()
	for {
		if !slices.ContainsFunc(proofs, func(proof dnsProof) bool {
			return !dnsTXTExists(poll, proof.Name, proof.Value)
		}) {
			return nil
		}
		select {
		case <-poll.Done():
			return errors.New("رکورد TXT تا پایان مهلت در DNS دیده نشد.")
		case <-ticker.C:
		}
	}
}

func (m *panelHTTPS) obtainArvanCertificate(ctx context.Context, settings httpsSettings) (certificateFiles, error) {
	provider := newArvanDNS(settings.Zone, settings.ArvanKey)
	provider.cleanup(m.dir)
	cleanup := filepath.Join(m.dir, arvanCleanupFile)
	records, err := storedArvanRecords(cleanup)
	if err != nil || len(records) != 0 {
		return certificateFiles{}, errors.New("حذف رکورد موقت قبلی در آروان ناموفق بود.")
	}
	client, err := connectACME(ctx, m.dir, dnsAccountKey)
	if err != nil {
		return certificateFiles{}, err
	}
	pending, err := requestDNSOrder(ctx, client, m.dir, settings.Domain, settings.wildcardZone())
	if err != nil {
		return certificateFiles{}, err
	}
	defer provider.cleanup(m.dir)
	for _, proof := range pending.Proofs {
		if dnsTXTExists(ctx, proof.Name, proof.Value) {
			continue
		}
		record, err := provider.createTXT(ctx, proof.Name, proof.Value)
		if err != nil {
			return certificateFiles{}, err
		}
		records = append(records, record)
		if err := writeJSON(cleanup, records); err != nil {
			clean, done := context.WithTimeout(context.Background(), 20*time.Second)
			defer done()
			provider.remove(clean, record)
			return certificateFiles{}, err
		}
	}
	if err := waitForDNSProof(ctx, pending.Proofs); err != nil {
		return certificateFiles{}, err
	}
	return finishDNSOrder(ctx, client, m.dir, pending)
}
