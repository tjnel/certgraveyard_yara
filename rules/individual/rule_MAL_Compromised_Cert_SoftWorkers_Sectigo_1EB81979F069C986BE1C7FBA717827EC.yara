import "pe"

rule MAL_Compromised_Cert_SoftWorkers_Sectigo_1EB81979F069C986BE1C7FBA717827EC {
   meta:
      description         = "Detects SoftWorkers with compromised cert (Sectigo)"
      author              = "TNEL (https://github.com/tjnel/certgraveyard_yara)"
      reference           = "https://certgraveyard.org"
      date                = "2026-12-01"
      version             = "1.0"

      hash                = "7083cebc34caa89b980cd5753fadaa52440b32da39b177a74edc0cd69b23b2c1"
      malware             = "SoftWorkers"
      malware_type        = "Unknown"
      malware_notes       = ""

      signer              = "Holliday Digital LLC"
      cert_issuer_short   = "Sectigo"
      cert_issuer         = "Sectigo Public Code Signing CA EV R36"
      cert_serial         = "1e:b8:19:79:f0:69:c9:86:be:1c:7f:ba:71:78:27:ec"
      cert_thumbprint     = "6c358a58bda6b98a991e86305c8d16cd4cbcf045"
      cert_valid_from     = "2026-12-01"
      cert_valid_to       = "2027-12-01"

      country             = "US"
      state               = "New York"
      locality            = "---"
      email               = "---"
      rdn_serial_number   = ""

   condition:
      uint16(0) == 0x5a4d and
      for any sig in pe.signatures : (
         sig.issuer contains "Sectigo Public Code Signing CA EV R36" and
         sig.serial == "1e:b8:19:79:f0:69:c9:86:be:1c:7f:ba:71:78:27:ec"
      )
}
