import "pe"

rule MAL_Compromised_Cert_Unknown_Sectigo_3AB719D8B19B7404DEDA9DD53F8EA04B {
   meta:
      description         = "Detects Unknown with compromised cert (Sectigo)"
      author              = "TNEL (https://github.com/tjnel/certgraveyard_yara)"
      reference           = "https://certgraveyard.org"
      date                = "2026-09-14"
      version             = "1.0"

      hash                = "210993b7d12bfbaf5562738739b04782f579537959f54bb168749d6f4892f5b9"
      malware             = "Unknown"
      malware_type        = "Unknown"
      malware_notes       = ""

      signer              = "KIROPRAKTOR GUSTAV SELLERGREN ANS"
      cert_issuer_short   = "Sectigo"
      cert_issuer         = "Sectigo Public Code Signing CA EV R36"
      cert_serial         = "3a:b7:19:d8:b1:9b:74:04:de:da:9d:d5:3f:8e:a0:4b"
      cert_thumbprint     = "16d0d3344900534a7e18475e57acc5adc5697a38"
      cert_valid_from     = "2026-09-14"
      cert_valid_to       = "2027-09-14"

      country             = "NO"
      state               = "Vestfold"
      locality            = "---"
      email               = "---"
      rdn_serial_number   = ""

   condition:
      uint16(0) == 0x5a4d and
      for any sig in pe.signatures : (
         sig.issuer contains "Sectigo Public Code Signing CA EV R36" and
         sig.serial == "3a:b7:19:d8:b1:9b:74:04:de:da:9d:d5:3f:8e:a0:4b"
      )
}
