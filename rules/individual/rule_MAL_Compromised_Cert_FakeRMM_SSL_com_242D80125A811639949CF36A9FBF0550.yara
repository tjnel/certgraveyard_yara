import "pe"

rule MAL_Compromised_Cert_FakeRMM_SSL_com_242D80125A811639949CF36A9FBF0550 {
   meta:
      description         = "Detects FakeRMM with compromised cert (SSL.com)"
      author              = "TNEL (https://github.com/tjnel/certgraveyard_yara)"
      reference           = "https://certgraveyard.org"
      date                = "2026-12-16"
      version             = "1.0"

      hash                = "d17a9e2c1311c5272c932b7b499fffd3f972bca21192cd56f995c0a8776b5ca2"
      malware             = "FakeRMM"
      malware_type        = "Unknown"
      malware_notes       = ""

      signer              = "SC DESIGNS LIMITED"
      cert_issuer_short   = "SSL.com"
      cert_issuer         = "SSL.com Code Signing Intermediate CA RSA R1"
      cert_serial         = "24:2d:80:12:5a:81:16:39:94:9c:f3:6a:9f:bf:05:50"
      cert_thumbprint     = "2639876565462ca42aa935c8dbcc05b9073a4aba"
      cert_valid_from     = "2026-12-16"
      cert_valid_to       = "2027-12-16"

      country             = "NG"
      state               = "Lagos"
      locality            = "Lagos"
      email               = "---"
      rdn_serial_number   = ""

   condition:
      uint16(0) == 0x5a4d and
      for any sig in pe.signatures : (
         sig.issuer contains "SSL.com Code Signing Intermediate CA RSA R1" and
         sig.serial == "24:2d:80:12:5a:81:16:39:94:9c:f3:6a:9f:bf:05:50"
      )
}
