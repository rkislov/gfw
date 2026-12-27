package server

import (
	"fmt"
	"math"
	"strings"
)

// Monitor messages also go to notifications outside the web interface.
// Match dataUnits.size, including promotion on rounding at a unit boundary.
func volumeLabel(bytes uint64) string {
	units := [...]string{"Б", "КиБ", "МиБ", "ГиБ", "ТиБ", "ПиБ", "ЭиБ"}
	n, i := float64(bytes), 0
	for n >= 1024-0.005 && i < len(units)-1 {
		n /= 1024
		i++
	}
	text := strings.TrimRight(strings.TrimRight(fmt.Sprintf("%.2f", math.Round(n*100)/100), "0"), ".")
	return strings.Replace(text, ".", ",", 1) + "\u00a0" + units[i]
}
