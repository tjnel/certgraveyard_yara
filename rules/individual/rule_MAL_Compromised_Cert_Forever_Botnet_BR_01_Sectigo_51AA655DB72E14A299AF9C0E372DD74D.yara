import "pe"

rule MAL_Compromised_Cert_Forever_Botnet_BR_01_Sectigo_51AA655DB72E14A299AF9C0E372DD74D {
   meta:
      description         = "Detects Forever Botnet,BR-01 with compromised cert (Sectigo)"
      author              = "TNEL (https://github.com/tjnel/certgraveyard_yara)"
      reference           = "https://certgraveyard.org"
      date                = "2026-09-21"
      version             = "1.0"

      hash                = "6ab518ba5050921a4f176c33a81c1ff6489bcd0e54a182fb5d0edf3c09140453"
      malware             = "Forever Botnet,BR-01"
      malware_type        = "Unknown"
      malware_notes       = ""

      signer              = "Listenmaa Consulting Oy"
      cert_issuer_short   = "Sectigo"
      cert_issuer         = "Sectigo Public Code Signing CA EV R36"
      cert_serial         = "51:aa:65:5d:b7:2e:14:a2:99:af:9c:0e:37:2d:d7:4d"
      cert_thumbprint     = "b01db81abc66d9a546d9fbeeee886318010c4d83"
      cert_valid_from     = "2026-09-21"
      cert_valid_to       = "2027-09-21"

      country             = "FI"
      state               = "Pirkanmaa"
      locality            = "---"
      email               = "---"
      rdn_serial_number   = ""

   condition:
      uint16(0) == 0x5a4d and
      for any sig in pe.signatures : (
         sig.issuer contains "Sectigo Public Code Signing CA EV R36" and
         sig.serial == "51:aa:65:5d:b7:2e:14:a2:99:af:9c:0e:37:2d:d7:4d"
      )
}
