import "pe"

rule MAL_Compromised_Cert_UNK_50_SSL_com_655B06A87D6825AD1B98ED8E24743B70 {
   meta:
      description         = "Detects UNK-50 with compromised cert (SSL.com)"
      author              = "TNEL (https://github.com/tjnel/certgraveyard_yara)"
      reference           = "https://certgraveyard.org"
      date                = "2026-11-07"
      version             = "1.0"

      hash                = "0b8345f943c9ec37fd8144ae2321ecbd0c8ddfdeecd6482e6fc23c4095d29636"
      malware             = "UNK-50"
      malware_type        = "Unknown"
      malware_notes       = ""

      signer              = "Briahviahn Brown Sloan"
      cert_issuer_short   = "SSL.com"
      cert_issuer         = "SSL.com Code Signing Intermediate CA RSA R1"
      cert_serial         = "65:5b:06:a8:7d:68:25:ad:1b:98:ed:8e:24:74:3b:70"
      cert_thumbprint     = "2f58c717513f9603ea91f9f2aaefa377dc223d38"
      cert_valid_from     = "2026-11-07"
      cert_valid_to       = "2027-11-07"

      country             = "US"
      state               = "North Carolina"
      locality            = "Laurinburg"
      email               = "---"
      rdn_serial_number   = ""

   condition:
      uint16(0) == 0x5a4d and
      for any sig in pe.signatures : (
         sig.issuer contains "SSL.com Code Signing Intermediate CA RSA R1" and
         sig.serial == "65:5b:06:a8:7d:68:25:ad:1b:98:ed:8e:24:74:3b:70"
      )
}
