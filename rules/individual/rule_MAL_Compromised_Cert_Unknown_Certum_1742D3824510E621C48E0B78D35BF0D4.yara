import "pe"

rule MAL_Compromised_Cert_Unknown_Certum_1742D3824510E621C48E0B78D35BF0D4 {
   meta:
      description         = "Detects Unknown with compromised cert (Certum)"
      author              = "TNEL (https://github.com/tjnel/certgraveyard_yara)"
      reference           = "https://certgraveyard.org"
      date                = "2026-09-03"
      version             = "1.0"

      hash                = "cb28496acdd7146e5cb2e87b391671337119370cc1ef04d7a8dc7497f8e82cdd"
      malware             = "Unknown"
      malware_type        = "Unknown"
      malware_notes       = ""

      signer              = "AI SCALE YAPAY ZEKA TEKN. LTD. STI."
      cert_issuer_short   = "Certum"
      cert_issuer         = "Certum Extended Validation Code Signing 2021 CA"
      cert_serial         = "17:42:d3:82:45:10:e6:21:c4:8e:0b:78:d3:5b:f0:d4"
      cert_thumbprint     = "1be29265bd7a2e30c6b27a1050197aa065bce8b7"
      cert_valid_from     = "2026-09-03"
      cert_valid_to       = "2027-09-03"

      country             = "TR"
      state               = "Istanbul"
      locality            = "Maltepe"
      email               = "---"
      rdn_serial_number   = ""

   condition:
      uint16(0) == 0x5a4d and
      for any sig in pe.signatures : (
         sig.issuer contains "Certum Extended Validation Code Signing 2021 CA" and
         sig.serial == "17:42:d3:82:45:10:e6:21:c4:8e:0b:78:d3:5b:f0:d4"
      )
}
