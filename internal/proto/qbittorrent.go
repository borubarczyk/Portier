package proto

import "regexp"

// QBitLogin: linie logu qBittorrenta o logowaniu do panelu. Program pisze je
// w swoim języku, ale w prawie każdym tłumaczeniu zostaje „WebAPI” lub „Web API”.
var QBitLogin = regexp.MustCompile(`(?i)^\([NW]\) \d{4}-\d\d-\d\dT\d\d:\d\d:\d\d - .*(?:(?:web|веб|уеб)[ -]?API|API web)`)
