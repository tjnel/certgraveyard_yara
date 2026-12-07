import "pe"

rule MAL_Compromised_Cert_FakeRMM_SSL_com_465667E472EB23DA5C367656AE216AD1 {
   meta:
      description         = "Detects FakeRMM with compromised cert (SSL.com)"
      author              = "TNEL (https://github.com/tjnel/certgraveyard_yara)"
      reference           = "https://certgraveyard.org"
      date                = "2026-10-29"
      version             = "1.0"

      hash                = "1ffb76d89f3fb8a184e9484c4986adffb57c159032f4d040019a0d7dc56eb58c"
      malware             = "FakeRMM"
      malware_type        = "Unknown"
      malware_notes       = ""

      signer              = "Zero NYX Technologies LLC"
      cert_issuer_short   = "SSL.com"
      cert_issuer         = "SSL.com EV Code Signing Intermediate CA RSA R3"
      cert_serial         = "46:56:67:e4:72:eb:23:da:5c:36:76:56:ae:21:6a:d1"
      cert_thumbprint     = "efeb011652fabc589bb8661c9065e839bf97478b"
      cert_valid_from     = "2026-10-29"
      cert_valid_to       = "2027-10-29"

      country             = "US"
      state               = "Colorado"
      locality            = "Denver"
      email               = "---"
      rdn_serial_number   = ""

   condition:
      uint16(0) == 0x5a4d and
      for any sig in pe.signatures : (
         sig.issuer contains "SSL.com EV Code Signing Intermediate CA RSA R3" and
         sig.serial == "46:56:67:e4:72:eb:23:da:5c:36:76:56:ae:21:6a:d1"
      )
}
