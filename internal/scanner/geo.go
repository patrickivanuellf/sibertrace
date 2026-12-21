package scanner

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"strings"

	"sibertrace/pkg/models"
)

// geoFields membatasi field yang diminta agar respons ringkas.
const geoFields = "status,message,country,regionName,city,isp,org,as,query"

type ipAPIResponse struct {
	Status     string `json:"status"`
	Message    string `json:"message"`
	Country    string `json:"country"`
	RegionName string `json:"regionName"`
	City       string `json:"city"`
	ISP        string `json:"isp"`
	Org        string `json:"org"`
	AS         string `json:"as"`
}

// lookupGeo mengambil geolokasi dan ASN dari ip-api.com (endpoint gratis tanpa API key).
// Catatan: tier gratis hanya mendukung HTTP dan dibatasi sekitar 45 permintaan per menit.
func (s *URLScanner) lookupGeo(ctx context.Context, ip netip.Addr) models.GeoInfo {
	info := models.GeoInfo{IP: ip.String()}
	endpoint := fmt.Sprintf("%s/json/%s?fields=%s", strings.TrimRight(s.GeoEndpoint, "/"), ip.String(), geoFields)

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		info.Error = fmt.Sprintf("bentuk request: %v", err)
		return info
	}
	req.Header.Set("User-Agent", s.UserAgent)

	client := &http.Client{Timeout: s.Timeout}
	resp, err := client.Do(req)
	if err != nil {
		info.Error = fmt.Sprintf("request geolokasi: %v", err)
		return info
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		info.Error = fmt.Sprintf("HTTP %d", resp.StatusCode)
		return info
	}

	var body ipAPIResponse
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<16)).Decode(&body); err != nil {
		info.Error = fmt.Sprintf("decode respons: %v", err)
		return info
	}
	if body.Status != "success" {
		info.Error = "provider: " + body.Message
		return info
	}

	info.Country = body.Country
	info.Region = body.RegionName
	info.City = body.City
	info.ISP = body.ISP
	info.Org = body.Org
	if fields := strings.Fields(body.AS); len(fields) > 0 {
		info.ASN = fields[0]
	}
	return info
}
