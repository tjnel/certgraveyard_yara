import "pe"

rule MAL_Compromised_Cert_SeroRAT_Certum_73B0D5A9CBCE85F16F82794B110779F3 {
   meta:
      description         = "Detects SeroRAT with compromised cert (Certum)"
      author              = "TNEL (https://github.com/tjnel/certgraveyard_yara)"
      reference           = "https://certgraveyard.org"
      date                = "2026-09-30"
      version             = "1.0"

      hash                = "df6c6bb53f8acd0c8e78223973d066e0b64012a2d5ba9bb7857fbc577995ea5d"
      malware             = "SeroRAT"
      malware_type        = "Unknown"
      malware_notes       = ""

      signer              = "Yishui Chenze E-Commerce Studio"
      cert_issuer_short   = "Certum"
      cert_issuer         = "Certum Extended Validation Code Signing 2021 CA"
      cert_serial         = "73:b0:d5:a9:cb:ce:85:f1:6f:82:79:4b:11:07:79:f3"
      cert_thumbprint     = "c56e3059e8fbcd91ba231961b2cd8e9d1a7ed1b0"
      cert_valid_from     = "2026-09-30"
      cert_valid_to       = "2027-09-30"

      country             = "CN"
      state               = "山东省"
      locality            = "临沂市"
      email               = "---"
      rdn_serial_number   = ""

   condition:
      uint16(0) == 0x5a4d and
      for any sig in pe.signatures : (
         sig.issuer contains "Certum Extended Validation Code Signing 2021 CA" and
         sig.serial == "73:b0:d5:a9:cb:ce:85:f1:6f:82:79:4b:11:07:79:f3"
      )
}
