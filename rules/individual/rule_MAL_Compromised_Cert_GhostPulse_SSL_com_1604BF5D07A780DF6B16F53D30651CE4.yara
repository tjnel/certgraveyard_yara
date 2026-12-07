import "pe"

rule MAL_Compromised_Cert_GhostPulse_SSL_com_1604BF5D07A780DF6B16F53D30651CE4 {
   meta:
      description         = "Detects GhostPulse with compromised cert (SSL.com)"
      author              = "TNEL (https://github.com/tjnel/certgraveyard_yara)"
      reference           = "https://certgraveyard.org"
      date                = "2026-11-12"
      version             = "1.0"

      hash                = "b767ade896b0e8b1d5e68e109ed1df96b6c7b130e47d012a1701395d3b23aef1"
      malware             = "GhostPulse"
      malware_type        = "Remote access tool"
      malware_notes       = ""

      signer              = "Carman Tew"
      cert_issuer_short   = "SSL.com"
      cert_issuer         = "SSL.com Code Signing Intermediate CA RSA R1"
      cert_serial         = "16:04:bf:5d:07:a7:80:df:6b:16:f5:3d:30:65:1c:e4"
      cert_thumbprint     = "84fc5c2d343f50157ab0f60e204ce774237364fd"
      cert_valid_from     = "2026-11-12"
      cert_valid_to       = "2027-11-12"

      country             = "US"
      state               = "North Carolina"
      locality            = "Laurinburg"
      email               = "---"
      rdn_serial_number   = ""

   condition:
      uint16(0) == 0x5a4d and
      for any sig in pe.signatures : (
         sig.issuer contains "SSL.com Code Signing Intermediate CA RSA R1" and
         sig.serial == "16:04:bf:5d:07:a7:80:df:6b:16:f5:3d:30:65:1c:e4"
      )
}
