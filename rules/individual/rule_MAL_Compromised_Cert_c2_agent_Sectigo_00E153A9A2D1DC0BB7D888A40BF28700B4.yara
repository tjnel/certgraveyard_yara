import "pe"

rule MAL_Compromised_Cert_c2_agent_Sectigo_00E153A9A2D1DC0BB7D888A40BF28700B4 {
   meta:
      description         = "Detects c2_agent with compromised cert (Sectigo)"
      author              = "TNEL (https://github.com/tjnel/certgraveyard_yara)"
      reference           = "https://certgraveyard.org"
      date                = "2026-11-12"
      version             = "1.0"

      hash                = "6c5e73adfd623290c1ec377611adf5b5c699f7b9684d4996abd084cd6d526ee7"
      malware             = "c2_agent"
      malware_type        = "Unknown"
      malware_notes       = ""

      signer              = "1090 Fishing Mapp Oy"
      cert_issuer_short   = "Sectigo"
      cert_issuer         = "Sectigo Public Code Signing CA EV R36"
      cert_serial         = "00:e1:53:a9:a2:d1:dc:0b:b7:d8:88:a4:0b:f2:87:00:b4"
      cert_thumbprint     = "7DB7A5277879A8C0F082C1A6B5C591CAC587F33E"
      cert_valid_from     = "2026-11-12"
      cert_valid_to       = "2027-11-12"

      country             = "FI"
      state               = "Keski-Suomi"
      locality            = "???"
      email               = "???"
      rdn_serial_number   = ""

   condition:
      uint16(0) == 0x5a4d and
      for any sig in pe.signatures : (
         sig.issuer contains "Sectigo Public Code Signing CA EV R36" and
         sig.serial == "00:e1:53:a9:a2:d1:dc:0b:b7:d8:88:a4:0b:f2:87:00:b4"
      )
}
