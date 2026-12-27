import "pe"

rule MAL_Compromised_Cert_FakeRMM_SSL_com_49D1D8983792DF359F987C997ED49073 {
   meta:
      description         = "Detects FakeRMM with compromised cert (SSL.com)"
      author              = "TNEL (https://github.com/tjnel/certgraveyard_yara)"
      reference           = "https://certgraveyard.org"
      date                = "2026-12-15"
      version             = "1.0"

      hash                = "3594f85261028bda61c57c0d37f360529af543a991613ce17e9803e20387f735"
      malware             = "FakeRMM"
      malware_type        = "Unknown"
      malware_notes       = ""

      signer              = "Nevin Pete Francis"
      cert_issuer_short   = "SSL.com"
      cert_issuer         = "SSL.com Code Signing Intermediate CA RSA R1"
      cert_serial         = "49:d1:d8:98:37:92:df:35:9f:98:7c:99:7e:d4:90:73"
      cert_thumbprint     = "119fa35568873ac6f4b130e5de837698e8dda6bb"
      cert_valid_from     = "2026-12-15"
      cert_valid_to       = "2027-12-15"

      country             = "US"
      state               = "Georgia"
      locality            = "Stone Mountain"
      email               = "---"
      rdn_serial_number   = ""

   condition:
      uint16(0) == 0x5a4d and
      for any sig in pe.signatures : (
         sig.issuer contains "SSL.com Code Signing Intermediate CA RSA R1" and
         sig.serial == "49:d1:d8:98:37:92:df:35:9f:98:7c:99:7e:d4:90:73"
      )
}
