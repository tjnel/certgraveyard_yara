import "pe"

rule MAL_Compromised_Cert_Nizlo_RMM_Loader_Microsoft_33000B463EC8436FF4C1E62E830000000B463E {
   meta:
      description         = "Detects Nizlo RMM Loader with compromised cert (Microsoft)"
      author              = "TNEL (https://github.com/tjnel/certgraveyard_yara)"
      reference           = "https://certgraveyard.org"
      date                = "2026-11-27"
      version             = "1.0"

      hash                = "221f23edc1db47817992cc6bb5b3c6f1a3a875e8b2fdc1bb97559412e5f8a748"
      malware             = "Nizlo RMM Loader"
      malware_type        = "Unknown"
      malware_notes       = ""

      signer              = "CLOUD 84 HOLDINGS, LLC"
      cert_issuer_short   = "Microsoft"
      cert_issuer         = "Microsoft ID Verified CS EOC CA 04"
      cert_serial         = "33:00:0b:46:3e:c8:43:6f:f4:c1:e6:2e:83:00:00:00:0b:46:3e"
      cert_thumbprint     = "b3c4ee0de6425250ee1817bd73f081f5bee37156"
      cert_valid_from     = "2026-11-27"
      cert_valid_to       = "2026-11-30"

      country             = "US"
      state               = "Florida"
      locality            = "Ocala"
      email               = "---"
      rdn_serial_number   = ""

   condition:
      uint16(0) == 0x5a4d and
      for any sig in pe.signatures : (
         sig.issuer contains "Microsoft ID Verified CS EOC CA 04" and
         sig.serial == "33:00:0b:46:3e:c8:43:6f:f4:c1:e6:2e:83:00:00:00:0b:46:3e"
      )
}
