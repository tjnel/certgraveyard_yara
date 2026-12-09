import "pe"

rule MAL_Compromised_Cert_Nizlo_RMM_Loader_Microsoft_33000BCFC4698E5D66FBA7B9B60000000BCFC4 {
   meta:
      description         = "Detects Nizlo RMM Loader with compromised cert (Microsoft)"
      author              = "TNEL (https://github.com/tjnel/certgraveyard_yara)"
      reference           = "https://certgraveyard.org"
      date                = "2026-12-02"
      version             = "1.0"

      hash                = "44e655840de61f70c038271856b451651a51c6b6a12e56a65708ea22c77dcdaf"
      malware             = "Nizlo RMM Loader"
      malware_type        = "Unknown"
      malware_notes       = ""

      signer              = "CLOUD 84 HOLDINGS, LLC"
      cert_issuer_short   = "Microsoft"
      cert_issuer         = "Microsoft ID Verified CS EOC CA 04"
      cert_serial         = "33:00:0b:cf:c4:69:8e:5d:66:fb:a7:b9:b6:00:00:00:0b:cf:c4"
      cert_thumbprint     = "712399e27971b0569c4b167e7fa028b323ac9c64"
      cert_valid_from     = "2026-12-02"
      cert_valid_to       = "2026-12-05"

      country             = "US"
      state               = "Florida"
      locality            = "Ocala"
      email               = "---"
      rdn_serial_number   = ""

   condition:
      uint16(0) == 0x5a4d and
      for any sig in pe.signatures : (
         sig.issuer contains "Microsoft ID Verified CS EOC CA 04" and
         sig.serial == "33:00:0b:cf:c4:69:8e:5d:66:fb:a7:b9:b6:00:00:00:0b:cf:c4"
      )
}
