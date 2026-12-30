import "pe"

rule MAL_Compromised_Cert_Traffer_Sectigo_3CC0302D530944E5210EB34C788D7694 {
   meta:
      description         = "Detects Traffer with compromised cert (Sectigo)"
      author              = "TNEL (https://github.com/tjnel/certgraveyard_yara)"
      reference           = "https://certgraveyard.org"
      date                = "2026-10-20"
      version             = "1.0"

      hash                = "5457da48f3a31e63b4106ab6ed03e4aae48f7bfa8f5190f81e4dd293fcd92282"
      malware             = "Traffer"
      malware_type        = "Unknown"
      malware_notes       = ""

      signer              = "Amerra Finland Oy"
      cert_issuer_short   = "Sectigo"
      cert_issuer         = "Sectigo Public Code Signing CA EV R36"
      cert_serial         = "3c:c0:30:2d:53:09:44:e5:21:0e:b3:4c:78:8d:76:94"
      cert_thumbprint     = "4e8d42c0ac8d8ebc7bf87e2b1d9663f8e3d45e96"
      cert_valid_from     = "2026-10-20"
      cert_valid_to       = "2027-10-20"

      country             = "FI"
      state               = "Pohjois-Savo"
      locality            = "---"
      email               = "---"
      rdn_serial_number   = ""

   condition:
      uint16(0) == 0x5a4d and
      for any sig in pe.signatures : (
         sig.issuer contains "Sectigo Public Code Signing CA EV R36" and
         sig.serial == "3c:c0:30:2d:53:09:44:e5:21:0e:b3:4c:78:8d:76:94"
      )
}
