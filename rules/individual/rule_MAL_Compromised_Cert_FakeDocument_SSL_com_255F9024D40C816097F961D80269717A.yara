import "pe"

rule MAL_Compromised_Cert_FakeDocument_SSL_com_255F9024D40C816097F961D80269717A {
   meta:
      description         = "Detects FakeDocument with compromised cert (SSL.com)"
      author              = "TNEL (https://github.com/tjnel/certgraveyard_yara)"
      reference           = "https://certgraveyard.org"
      date                = "2026-12-08"
      version             = "1.0"

      hash                = "a2c60a032921d4d14225e90e7df7fcca47cb4bef762b906bde520913e2cc77c2"
      malware             = "FakeDocument"
      malware_type        = "Unknown"
      malware_notes       = ""

      signer              = "Echo Lynn Miller"
      cert_issuer_short   = "SSL.com"
      cert_issuer         = "SSL.com Code Signing Intermediate CA RSA R1"
      cert_serial         = "25:5f:90:24:d4:0c:81:60:97:f9:61:d8:02:69:71:7a"
      cert_thumbprint     = "352824fca08068a3c0966588368742353fb5f9c0"
      cert_valid_from     = "2026-12-08"
      cert_valid_to       = "2027-12-08"

      country             = "US"
      state               = "Kentucky"
      locality            = "Symsonia"
      email               = "---"
      rdn_serial_number   = ""

   condition:
      uint16(0) == 0x5a4d and
      for any sig in pe.signatures : (
         sig.issuer contains "SSL.com Code Signing Intermediate CA RSA R1" and
         sig.serial == "25:5f:90:24:d4:0c:81:60:97:f9:61:d8:02:69:71:7a"
      )
}
