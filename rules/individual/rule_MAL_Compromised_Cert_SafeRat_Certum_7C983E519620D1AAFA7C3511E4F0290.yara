import "pe"

rule MAL_Compromised_Cert_SafeRat_Certum_7C983E519620D1AAFA7C3511E4F0290 {
   meta:
      description         = "Detects SafeRat with compromised cert (Certum)"
      author              = "TNEL (https://github.com/tjnel/certgraveyard_yara)"
      reference           = "https://certgraveyard.org"
      date                = "2026-11-25"
      version             = "1.0"

      hash                = "ea40b73562cd9fd0fd9d62ebcedcfda0dabde33b963b00012bafa91837a11074"
      malware             = "SafeRat"
      malware_type        = "Unknown"
      malware_notes       = ""

      signer              = "MaxThinking Software Ltd"
      cert_issuer_short   = "Certum"
      cert_issuer         = "Certum Extended Validation Code Signing 2021 CA"
      cert_serial         = "7c:98:3e:51:96:20:d1:aa:fa:7c:35:11:e4:f0:29:0"
      cert_thumbprint     = "f62e14fdc394919e7f01625032fbd2a97646293a"
      cert_valid_from     = "2026-11-25"
      cert_valid_to       = "2027-11-25"

      country             = "CN"
      state               = "Guangxi"
      locality            = "Yulin"
      email               = "---"
      rdn_serial_number   = ""

   condition:
      uint16(0) == 0x5a4d and
      for any sig in pe.signatures : (
         sig.issuer contains "Certum Extended Validation Code Signing 2021 CA" and
         sig.serial == "7c:98:3e:51:96:20:d1:aa:fa:7c:35:11:e4:f0:29:0"
      )
}
