import "pe"

rule MAL_Compromised_Cert_Certificate_warming_Sectigo_39C4A8811EDFC22615DF12227F638FDC {
   meta:
      description         = "Detects Certificate warming with compromised cert (Sectigo)"
      author              = "TNEL (https://github.com/tjnel/certgraveyard_yara)"
      reference           = "https://certgraveyard.org"
      date                = "2026-09-30"
      version             = "1.0"

      hash                = "c23fd68bc177d579a0d345e657210a5495f90352f5fe0d031b7494d3de346e51"
      malware             = "Certificate warming"
      malware_type        = "Unknown"
      malware_notes       = ""

      signer              = "ZA-ZA d.o.o."
      cert_issuer_short   = "Sectigo"
      cert_issuer         = "Sectigo Public Code Signing CA EV R36"
      cert_serial         = "39:c4:a8:81:1e:df:c2:26:15:df:12:22:7f:63:8f:dc"
      cert_thumbprint     = "e02d06a5aa8723e70c393e81191a87392e305c0f"
      cert_valid_from     = "2026-09-30"
      cert_valid_to       = "2027-09-30"

      country             = "HR"
      state               = "Primorsko-goranska županija"
      locality            = "---"
      email               = "---"
      rdn_serial_number   = ""

   condition:
      uint16(0) == 0x5a4d and
      for any sig in pe.signatures : (
         sig.issuer contains "Sectigo Public Code Signing CA EV R36" and
         sig.serial == "39:c4:a8:81:1e:df:c2:26:15:df:12:22:7f:63:8f:dc"
      )
}
