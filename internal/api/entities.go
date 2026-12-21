package api

import (
	"net/http"
	"slices"
	"strings"
)

// presidioNames maps the Redactr labels that Presidio calls differently.
var presidioNames = map[string]string{
	"EMAIL":          "EMAIL_ADDRESS",
	"PHONE":          "PHONE_NUMBER",
	"CREDIT-CARD":    "CREDIT_CARD",
	"IBAN":           "IBAN_CODE",
	"IP-ADDRESS":     "IP_ADDRESS",
	"IPV6-ADDRESS":   "IP_ADDRESS",
	"SSN":            "US_SSN",
	"BSN":            "NL_BSN",
	"PASSPORT":       "US_PASSPORT",
	"DRIVER-LICENSE": "US_DRIVER_LICENSE",
	"BANK-ACCOUNT":   "US_BANK_NUMBER",
}

// EntityName returns the Presidio entity type for a Redactr label.
func EntityName(label string) string {
	if name, ok := presidioNames[label]; ok {
		return name
	}
	return strings.ReplaceAll(label, "-", "_")
}

// supportedEntities are the entity types that the detector finds, sorted. The
// Presidio types that need an ML engine (PERSON, LOCATION, ORGANIZATION,
// DATE_TIME, NRP, US_ITIN and others) are not in the list.
var supportedEntities = func() []string {
	labels := []string{
		"AWS-ACCESS-KEY", "AWS-SECRET-KEY", "BANK-ACCOUNT", "BSN", "CC-EXPIRY",
		"CONNECTION-STRING", "CREDIT-CARD", "DRIVER-LICENSE", "EMAIL", "ENV-SECRET",
		"GCP-API-KEY", "GENERIC-SECRET", "HIGH-ENTROPY", "IBAN", "IMEI", "INSURANCE-ID",
		"IP-ADDRESS", "IPV6-ADDRESS", "JWT", "MAC-ADDRESS", "PASSPORT", "PHONE",
		"PRIVATE-KEY", "SSN", "URL-CREDENTIAL",
	}
	names := make([]string, len(labels))
	for i, l := range labels {
		names[i] = EntityName(l)
	}
	slices.Sort(names)
	return slices.Compact(names)
}()

// supportedEntitiesHandler answers GET /supportedentities as Presidio does.
func supportedEntitiesHandler(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", http.MethodGet)
		writeError(w, http.StatusMethodNotAllowed, "use GET")
		return
	}
	writeJSON(w, http.StatusOK, supportedEntities)
}
