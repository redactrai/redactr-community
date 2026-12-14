package api

import "strings"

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
