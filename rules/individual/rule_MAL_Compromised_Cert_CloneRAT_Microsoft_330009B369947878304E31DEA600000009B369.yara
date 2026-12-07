import "pe"

rule MAL_Compromised_Cert_CloneRAT_Microsoft_330009B369947878304E31DEA600000009B369 {
   meta:
      description         = "Detects CloneRAT with compromised cert (Microsoft)"
      author              = "TNEL (https://github.com/tjnel/certgraveyard_yara)"
      reference           = "https://certgraveyard.org"
      date                = "2026-10-29"
      version             = "1.0"

      hash                = "221a90f92499cc709137bd0b7f2c28c2e9252a3728c77bfc623179f5073f79ce"
      malware             = "CloneRAT"
      malware_type        = "Unknown"
      malware_notes       = ""

      signer              = "Tobias Weihmann Software Development OÜ"
      cert_issuer_short   = "Microsoft"
      cert_issuer         = "Microsoft ID Verified CS AOC CA 03"
      cert_serial         = "33:00:09:b3:69:94:78:78:30:4e:31:de:a6:00:00:00:09:b3:69"
      cert_thumbprint     = "76d7450d0c3090fda8d87bc35dee374ce3db8d88"
      cert_valid_from     = "2026-10-29"
      cert_valid_to       = "2026-11-01"

      country             = "EE"
      state               = "Harjumaa"
      locality            = "Tallinn"
      email               = "---"
      rdn_serial_number   = ""

   condition:
      uint16(0) == 0x5a4d and
      for any sig in pe.signatures : (
         sig.issuer contains "Microsoft ID Verified CS AOC CA 03" and
         sig.serial == "33:00:09:b3:69:94:78:78:30:4e:31:de:a6:00:00:00:09:b3:69"
      )
}
