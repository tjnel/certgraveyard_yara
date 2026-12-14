import "pe"

rule MAL_Compromised_Cert_Unknown_Sectigo_45C4500F8E479D214CD77912E6609348 {
   meta:
      description         = "Detects Unknown with compromised cert (Sectigo)"
      author              = "TNEL (https://github.com/tjnel/certgraveyard_yara)"
      reference           = "https://certgraveyard.org"
      date                = "2026-11-26"
      version             = "1.0"

      hash                = "a63c0144298bc6bae5054d8805012b9e08d1563f06a8425af0a1d3f1c2475eac"
      malware             = "Unknown"
      malware_type        = "Unknown"
      malware_notes       = ""

      signer              = "BRIXON S.A. DE C.V."
      cert_issuer_short   = "Sectigo"
      cert_issuer         = "Sectigo Public Code Signing CA EV R36"
      cert_serial         = "45:c4:50:0f:8e:47:9d:21:4c:d7:79:12:e6:60:93:48"
      cert_thumbprint     = "fccf342fba37b890d36d71633f3af5a843aa2598"
      cert_valid_from     = "2026-11-26"
      cert_valid_to       = "2028-02-24"

      country             = "MX"
      state               = "Ciudad de México"
      locality            = "---"
      email               = "---"
      rdn_serial_number   = ""

   condition:
      uint16(0) == 0x5a4d and
      for any sig in pe.signatures : (
         sig.issuer contains "Sectigo Public Code Signing CA EV R36" and
         sig.serial == "45:c4:50:0f:8e:47:9d:21:4c:d7:79:12:e6:60:93:48"
      )
}
