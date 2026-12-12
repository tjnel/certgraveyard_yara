import "pe"

rule MAL_Compromised_Cert_Unknown_Certum_32DE572042A894CF77D035ED72064365 {
   meta:
      description         = "Detects Unknown with compromised cert (Certum)"
      author              = "TNEL (https://github.com/tjnel/certgraveyard_yara)"
      reference           = "https://certgraveyard.org"
      date                = "2026-12-01"
      version             = "1.0"

      hash                = "762228a620041b98c9933d0eb8365f854af3214fdfcddfa3d28667276908eaf8"
      malware             = "Unknown"
      malware_type        = "Unknown"
      malware_notes       = ""

      signer              = "邓敏敏"
      cert_issuer_short   = "Certum"
      cert_issuer         = "Certum Code Signing 2021 CA"
      cert_serial         = "32:de:57:20:42:a8:94:cf:77:d0:35:ed:72:06:43:65"
      cert_thumbprint     = "286839bbf4ff19fb36684e71aa61f5e568b0ad46"
      cert_valid_from     = "2026-12-01"
      cert_valid_to       = "2027-12-01"

      country             = "CN"
      state               = "湖南"
      locality            = "邵阳"
      email               = "---"
      rdn_serial_number   = ""

   condition:
      uint16(0) == 0x5a4d and
      for any sig in pe.signatures : (
         sig.issuer contains "Certum Code Signing 2021 CA" and
         sig.serial == "32:de:57:20:42:a8:94:cf:77:d0:35:ed:72:06:43:65"
      )
}
