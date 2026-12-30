package factory

import (
	"testing"

	"github.com/asaskevich/govalidator"
)

func TestGeoSatelliteSliceValidation(t *testing.T) {
	tests := []struct {
		name    string
		slice   GeoSatelliteSlice
		wantErr bool
	}{
		{"valid", GeoSatelliteSlice{Fqdn: "sat.example.com", Sst: 1, Sd: "000002", Dnn: "sat-edge"}, false},
		{"valid without SD", GeoSatelliteSlice{Fqdn: "sat.example.com", Sst: 1, Dnn: "sat-edge"}, false},
		{"missing FQDN", GeoSatelliteSlice{Sst: 1, Sd: "000002", Dnn: "sat-edge"}, true},
		{"FQDN that is not a domain name", GeoSatelliteSlice{Fqdn: "not a name", Sst: 1, Dnn: "sat-edge"}, true},
		{"missing SST", GeoSatelliteSlice{Fqdn: "sat.example.com", Sd: "000002", Dnn: "sat-edge"}, true},
		{"missing DNN", GeoSatelliteSlice{Fqdn: "sat.example.com", Sst: 1, Sd: "000002"}, true},
		{"SD too short", GeoSatelliteSlice{Fqdn: "sat.example.com", Sst: 1, Sd: "0002", Dnn: "sat-edge"}, true},
		{"SD not hex", GeoSatelliteSlice{Fqdn: "sat.example.com", Sst: 1, Sd: "00000g", Dnn: "sat-edge"}, true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if _, err := govalidator.ValidateStruct(&tt.slice); (err != nil) != tt.wantErr {
				t.Errorf("ValidateStruct() error = %v, wantErr %v", err, tt.wantErr)
			}
		})
	}
}
