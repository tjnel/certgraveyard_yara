import "pe"

rule MAL_Compromised_Cert_SoftHub_Sectigo_DD4C0277497D99DF84AC440DA382048B {
   meta:
      description         = "Detects SoftHub with compromised cert (Sectigo)"
      author              = "TNEL (https://github.com/tjnel/certgraveyard_yara)"
      reference           = "https://certgraveyard.org"
      date                = "2026-11-02"
      version             = "1.0"

      hash                = "7151cd8a9178fd532660c853eecfdbf2b437f8f492e953c0a6b5320b6f245f20"
      malware             = "SoftHub"
      malware_type        = "Unknown"
      malware_notes       = ""

      signer              = "TECHNOLOGY GARAGE LTD"
      cert_issuer_short   = "Sectigo"
      cert_issuer         = "Sectigo Public Code Signing CA EV R36"
      cert_serial         = "dd:4c:02:77:49:7d:99:df:84:ac:44:0d:a3:82:04:8b"
      cert_thumbprint     = "29c08b530eb396f01009daba8c329f2ae64601d5"
      cert_valid_from     = "2026-11-02"
      cert_valid_to       = "2027-11-02"

      country             = "GB"
      state               = "Middlesex"
      locality            = "---"
      email               = "---"
      rdn_serial_number   = ""

   condition:
      uint16(0) == 0x5a4d and
      for any sig in pe.signatures : (
         sig.issuer contains "Sectigo Public Code Signing CA EV R36" and
         sig.serial == "dd:4c:02:77:49:7d:99:df:84:ac:44:0d:a3:82:04:8b"
      )
}
