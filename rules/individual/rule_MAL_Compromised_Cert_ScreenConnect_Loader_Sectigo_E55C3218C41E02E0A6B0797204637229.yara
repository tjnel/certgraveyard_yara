import "pe"

rule MAL_Compromised_Cert_ScreenConnect_Loader_Sectigo_E55C3218C41E02E0A6B0797204637229 {
   meta:
      description         = "Detects ScreenConnect Loader with compromised cert (Sectigo)"
      author              = "TNEL (https://github.com/tjnel/certgraveyard_yara)"
      reference           = "https://certgraveyard.org"
      date                = "2026-03-06"
      version             = "1.0"

      hash                = "b7151a71211e8edfb4ee27453cebc32cb3c475afcb6682b385593057b813d9cb"
      malware             = "ScreenConnect Loader"
      malware_type        = "Unknown"
      malware_notes       = ""

      signer              = "innuso (Anthony Carmelo Innuso)"
      cert_issuer_short   = "Sectigo"
      cert_issuer         = "Sectigo Public Code Signing CA R36"
      cert_serial         = "e5:5c:32:18:c4:1e:02:e0:a6:b0:79:72:04:63:72:29"
      cert_thumbprint     = "3b911b7106f2c8b30ad2ecbb3106510f575c670d"
      cert_valid_from     = "2026-03-06"
      cert_valid_to       = "2027-03-06"

      country             = "ES"
      state               = "Madrid, Comunidad de"
      locality            = "---"
      email               = "---"
      rdn_serial_number   = ""

   condition:
      uint16(0) == 0x5a4d and
      for any sig in pe.signatures : (
         sig.issuer contains "Sectigo Public Code Signing CA R36" and
         sig.serial == "e5:5c:32:18:c4:1e:02:e0:a6:b0:79:72:04:63:72:29"
      )
}
