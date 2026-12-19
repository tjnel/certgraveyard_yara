import "pe"

rule MAL_Compromised_Cert_ReggerTaskBot_Sectigo_1432B1AA1130A7FD3282702F90DE8BBD {
   meta:
      description         = "Detects ReggerTaskBot with compromised cert (Sectigo)"
      author              = "TNEL (https://github.com/tjnel/certgraveyard_yara)"
      reference           = "https://certgraveyard.org"
      date                = "2026-12-03"
      version             = "1.0"

      hash                = "4107ddbaa85fa84d24c01253e5849a17a9e0aa1fec0137164aa2a153f1a25a6d"
      malware             = "ReggerTaskBot"
      malware_type        = "Unknown"
      malware_notes       = ""

      signer              = "E REGNSKAP & FORVALTNING AS"
      cert_issuer_short   = "Sectigo"
      cert_issuer         = "Sectigo Public Code Signing CA EV R36"
      cert_serial         = "14:32:b1:aa:11:30:a7:fd:32:82:70:2f:90:de:8b:bd"
      cert_thumbprint     = "0286ef2a7420fc972409b12322c6750440031469"
      cert_valid_from     = "2026-12-03"
      cert_valid_to       = "2027-12-03"

      country             = "NO"
      state               = "Viken"
      locality            = "---"
      email               = "---"
      rdn_serial_number   = ""

   condition:
      uint16(0) == 0x5a4d and
      for any sig in pe.signatures : (
         sig.issuer contains "Sectigo Public Code Signing CA EV R36" and
         sig.serial == "14:32:b1:aa:11:30:a7:fd:32:82:70:2f:90:de:8b:bd"
      )
}
