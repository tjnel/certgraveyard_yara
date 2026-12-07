import "pe"

rule MAL_Compromised_Cert_FakeRMM_SSL_com_1BAB2B462FCD305B618D111D4C0CD216 {
   meta:
      description         = "Detects FakeRMM with compromised cert (SSL.com)"
      author              = "TNEL (https://github.com/tjnel/certgraveyard_yara)"
      reference           = "https://certgraveyard.org"
      date                = "2026-11-23"
      version             = "1.0"

      hash                = "de07d91930554a2c6fa54d30c52d79264871850007732f207718fbc43b1c2acf"
      malware             = "FakeRMM"
      malware_type        = "Unknown"
      malware_notes       = ""

      signer              = "Ex 313 LTD"
      cert_issuer_short   = "SSL.com"
      cert_issuer         = "SSL.com Code Signing Intermediate CA RSA R1"
      cert_serial         = "1b:ab:2b:46:2f:cd:30:5b:61:8d:11:1d:4c:0c:d2:16"
      cert_thumbprint     = "49694fadbbf2fde248bcba18fc107064822f061c"
      cert_valid_from     = "2026-11-23"
      cert_valid_to       = "2027-11-23"

      country             = "NG"
      state               = "Lagos"
      locality            = "Lekki"
      email               = "---"
      rdn_serial_number   = ""

   condition:
      uint16(0) == 0x5a4d and
      for any sig in pe.signatures : (
         sig.issuer contains "SSL.com Code Signing Intermediate CA RSA R1" and
         sig.serial == "1b:ab:2b:46:2f:cd:30:5b:61:8d:11:1d:4c:0c:d2:16"
      )
}
