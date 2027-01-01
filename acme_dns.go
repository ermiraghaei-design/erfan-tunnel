package main

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"time"

	"golang.org/x/crypto/acme"
)

const dnsAccountKey = "acme-dns-account.key"
const dnsPendingFile = "panel-dns-challenge.json"

type dnsOrder struct {
	Domain, OrderURI, AuthorizationURI, ChallengeURI, Value string
	Expires                                                 time.Time
}

func (o dnsOrder) recordName() string { return "_acme-challenge." + o.Domain }

func readDNSOrder(dir, domain string) (dnsOrder, bool) {
	var order dnsOrder
	err := readJSON(filepath.Join(dir, dnsPendingFile), &order)
	return order, err == nil && order.Domain == domain && time.Now().Before(order.Expires)
}

func requestDNSOrder(ctx context.Context, client *acme.Client, dir, domain string) (dnsOrder, error) {
	if order, ok := readDNSOrder(dir, domain); ok {
		return order, nil
	}
	order, err := client.AuthorizeOrder(ctx, acme.DomainIDs(domain))
	if err != nil {
		return dnsOrder{}, err
	}
	if len(order.AuthzURLs) != 1 {
		return dnsOrder{}, errors.New("unexpected number of authorizations")
	}
	auth, err := client.GetAuthorization(ctx, order.AuthzURLs[0])
	if err != nil {
		return dnsOrder{}, err
	}
	pending := dnsOrder{Domain: domain, OrderURI: order.URI, AuthorizationURI: order.AuthzURLs[0], Expires: order.Expires}
	if auth.Status != acme.StatusValid {
		challenge := slices.IndexFunc(auth.Challenges, func(c *acme.Challenge) bool { return c.Type == "dns-01" })
		if challenge < 0 {
			return dnsOrder{}, errors.New("مرجع صدور، اعتبارسنجی DNS را ارائه نکرد.")
		}
		entry := auth.Challenges[challenge]
		pending.ChallengeURI = entry.URI
		pending.Value, err = client.DNS01ChallengeRecord(entry.Token)
		if err != nil {
			return dnsOrder{}, err
		}
	}
	if pending.Expires.IsZero() {
		pending.Expires = time.Now().Add(time.Hour)
	}
	err = writeJSON(filepath.Join(dir, dnsPendingFile), pending)
	return pending, err
}

func finishDNSOrder(ctx context.Context, client *acme.Client, dir string, pending dnsOrder) (certificateFiles, error) {
	if pending.ChallengeURI != "" {
		auth, err := client.GetAuthorization(ctx, pending.AuthorizationURI)
		if err != nil {
			return certificateFiles{}, err
		}
		switch auth.Status {
		case acme.StatusPending:
			if _, err = client.Accept(ctx, &acme.Challenge{URI: pending.ChallengeURI}); err != nil {
				return certificateFiles{}, err
			}
			if _, err = client.WaitAuthorization(ctx, pending.AuthorizationURI); err != nil {
				return certificateFiles{}, err
			}
		case acme.StatusValid:
		default:
			os.Remove(filepath.Join(dir, dnsPendingFile))
			return certificateFiles{}, errors.New("درخواست DNS قبلی منقضی یا نامعتبر است.")
		}
	}
	return finalizeCertificate(ctx, client, pending.OrderURI, pending.Domain)
}
