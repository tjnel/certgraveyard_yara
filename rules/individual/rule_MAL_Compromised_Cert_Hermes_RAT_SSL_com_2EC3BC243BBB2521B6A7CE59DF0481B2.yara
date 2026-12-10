import "pe"

rule MAL_Compromised_Cert_Hermes_RAT_SSL_com_2EC3BC243BBB2521B6A7CE59DF0481B2 {
   meta:
      description         = "Detects Hermes RAT with compromised cert (SSL.com)"
      author              = "TNEL (https://github.com/tjnel/certgraveyard_yara)"
      reference           = "https://certgraveyard.org"
      date                = "2026-11-06"
      version             = "1.0"

      hash                = "89d44c0230b1897211262a7969a1fb6a94a88c0895f507556fd3d54eaac7ec80"
      malware             = "Hermes RAT"
      malware_type        = "Unknown"
      malware_notes       = ""

      signer              = "Alishia Ferneau"
      cert_issuer_short   = "SSL.com"
      cert_issuer         = "SSL.com Code Signing Intermediate CA RSA R1"
      cert_serial         = "2e:c3:bc:24:3b:bb:25:21:b6:a7:ce:59:df:04:81:b2"
      cert_thumbprint     = "d587a8cdcf3edda2ae02b55d031927aa12babf52"
      cert_valid_from     = "2026-11-06"
      cert_valid_to       = "2027-11-06"

      country             = "US"
      state               = "Iowa"
      locality            = "Des Moines"
      email               = "---"
      rdn_serial_number   = ""

   condition:
      uint16(0) == 0x5a4d and
      for any sig in pe.signatures : (
         sig.issuer contains "SSL.com Code Signing Intermediate CA RSA R1" and
         sig.serial == "2e:c3:bc:24:3b:bb:25:21:b6:a7:ce:59:df:04:81:b2"
      )
}
