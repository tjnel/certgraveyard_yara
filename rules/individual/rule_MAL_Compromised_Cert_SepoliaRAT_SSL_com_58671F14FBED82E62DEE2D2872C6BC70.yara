import "pe"

rule MAL_Compromised_Cert_SepoliaRAT_SSL_com_58671F14FBED82E62DEE2D2872C6BC70 {
   meta:
      description         = "Detects SepoliaRAT with compromised cert (SSL.com)"
      author              = "TNEL (https://github.com/tjnel/certgraveyard_yara)"
      reference           = "https://certgraveyard.org"
      date                = "2026-11-05"
      version             = "1.0"

      hash                = "8c8ae0c53dfc07cc2e156325e4e45640234f534d48e1c11fbf3706f8a9a12c89"
      malware             = "SepoliaRAT"
      malware_type        = "Unknown"
      malware_notes       = ""

      signer              = "Denae Evans"
      cert_issuer_short   = "SSL.com"
      cert_issuer         = "SSL.com Code Signing Intermediate CA RSA R1"
      cert_serial         = "58:67:1f:14:fb:ed:82:e6:2d:ee:2d:28:72:c6:bc:70"
      cert_thumbprint     = "ee775b1b706d070bb10946da01ff24601a7db88c"
      cert_valid_from     = "2026-11-05"
      cert_valid_to       = "2027-11-05"

      country             = "US"
      state               = "Ohio"
      locality            = "Cincinnati"
      email               = "---"
      rdn_serial_number   = ""

   condition:
      uint16(0) == 0x5a4d and
      for any sig in pe.signatures : (
         sig.issuer contains "SSL.com Code Signing Intermediate CA RSA R1" and
         sig.serial == "58:67:1f:14:fb:ed:82:e6:2d:ee:2d:28:72:c6:bc:70"
      )
}
