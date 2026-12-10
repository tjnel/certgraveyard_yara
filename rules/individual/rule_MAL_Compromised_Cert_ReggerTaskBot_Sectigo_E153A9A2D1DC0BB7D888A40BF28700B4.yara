import "pe"

rule MAL_Compromised_Cert_ReggerTaskBot_Sectigo_E153A9A2D1DC0BB7D888A40BF28700B4 {
   meta:
      description         = "Detects ReggerTaskBot with compromised cert (Sectigo)"
      author              = "TNEL (https://github.com/tjnel/certgraveyard_yara)"
      reference           = "https://certgraveyard.org"
      date                = "2026-11-12"
      version             = "1.0"

      hash                = "bf9b43f92423c47c6516d5e4af79fc0fef1355e49c9cbe88fd0271cda7268a76"
      malware             = "ReggerTaskBot"
      malware_type        = "Unknown"
      malware_notes       = ""

      signer              = "1090 Fishing Mapp Oy"
      cert_issuer_short   = "Sectigo"
      cert_issuer         = "Sectigo Public Code Signing CA EV R36"
      cert_serial         = "e1:53:a9:a2:d1:dc:0b:b7:d8:88:a4:0b:f2:87:00:b4"
      cert_thumbprint     = "7db7a5277879a8c0f082c1a6b5c591cac587f33e"
      cert_valid_from     = "2026-11-12"
      cert_valid_to       = "2027-11-12"

      country             = "FI"
      state               = "Keski-Suomi"
      locality            = "---"
      email               = "---"
      rdn_serial_number   = ""

   condition:
      uint16(0) == 0x5a4d and
      for any sig in pe.signatures : (
         sig.issuer contains "Sectigo Public Code Signing CA EV R36" and
         sig.serial == "e1:53:a9:a2:d1:dc:0b:b7:d8:88:a4:0b:f2:87:00:b4"
      )
}
