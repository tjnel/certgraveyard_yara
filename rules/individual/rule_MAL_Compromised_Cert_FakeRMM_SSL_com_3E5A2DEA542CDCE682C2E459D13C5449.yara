import "pe"

rule MAL_Compromised_Cert_FakeRMM_SSL_com_3E5A2DEA542CDCE682C2E459D13C5449 {
   meta:
      description         = "Detects FakeRMM with compromised cert (SSL.com)"
      author              = "TNEL (https://github.com/tjnel/certgraveyard_yara)"
      reference           = "https://certgraveyard.org"
      date                = "2026-12-10"
      version             = "1.0"

      hash                = "11eb7ae13b7ddc016420584845788722136d946a67b7c7d794cba0df7e7d6e32"
      malware             = "FakeRMM"
      malware_type        = "Unknown"
      malware_notes       = ""

      signer              = "Thomas J Mercer"
      cert_issuer_short   = "SSL.com"
      cert_issuer         = "SSL.com Code Signing Intermediate CA RSA R1"
      cert_serial         = "3e:5a:2d:ea:54:2c:dc:e6:82:c2:e4:59:d1:3c:54:49"
      cert_thumbprint     = "51ef57c64b74face627a66d9f0c1633c5fb6385e"
      cert_valid_from     = "2026-12-10"
      cert_valid_to       = "2027-12-10"

      country             = "US"
      state               = "Pennsylvania"
      locality            = "Pittsburgh"
      email               = "---"
      rdn_serial_number   = ""

   condition:
      uint16(0) == 0x5a4d and
      for any sig in pe.signatures : (
         sig.issuer contains "SSL.com Code Signing Intermediate CA RSA R1" and
         sig.serial == "3e:5a:2d:ea:54:2c:dc:e6:82:c2:e4:59:d1:3c:54:49"
      )
}
