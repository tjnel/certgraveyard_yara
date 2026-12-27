import "pe"

rule MAL_Compromised_Cert_FakeRMM_SSL_com_48A5B6B6A837C5AD7177BA02D2252400 {
   meta:
      description         = "Detects FakeRMM with compromised cert (SSL.com)"
      author              = "TNEL (https://github.com/tjnel/certgraveyard_yara)"
      reference           = "https://certgraveyard.org"
      date                = "2026-12-15"
      version             = "1.0"

      hash                = "f615a6b2feae77219ec5a41c58982923301a4f463ba883e319b7cac47ec3e580"
      malware             = "FakeRMM"
      malware_type        = "Unknown"
      malware_notes       = ""

      signer              = "Tyson Oscar Johnson"
      cert_issuer_short   = "SSL.com"
      cert_issuer         = "SSL.com Code Signing Intermediate CA RSA R1"
      cert_serial         = "48:a5:b6:b6:a8:37:c5:ad:71:77:ba:02:d2:25:24:00"
      cert_thumbprint     = "e133291b797da18a3c7b8f0727ee3b9ae0e907e6"
      cert_valid_from     = "2026-12-15"
      cert_valid_to       = "2027-12-15"

      country             = "US"
      state               = "Wyoming"
      locality            = "Green River"
      email               = "---"
      rdn_serial_number   = ""

   condition:
      uint16(0) == 0x5a4d and
      for any sig in pe.signatures : (
         sig.issuer contains "SSL.com Code Signing Intermediate CA RSA R1" and
         sig.serial == "48:a5:b6:b6:a8:37:c5:ad:71:77:ba:02:d2:25:24:00"
      )
}
