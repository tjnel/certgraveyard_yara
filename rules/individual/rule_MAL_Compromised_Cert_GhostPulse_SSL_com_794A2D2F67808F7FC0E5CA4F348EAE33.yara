import "pe"

rule MAL_Compromised_Cert_GhostPulse_SSL_com_794A2D2F67808F7FC0E5CA4F348EAE33 {
   meta:
      description         = "Detects GhostPulse with compromised cert (SSL.com)"
      author              = "TNEL (https://github.com/tjnel/certgraveyard_yara)"
      reference           = "https://certgraveyard.org"
      date                = "2026-10-25"
      version             = "1.0"

      hash                = "d958b6f75368f1b285aed0662ea3ce2c41225d5d972cbfed129efa6f38b6bb81"
      malware             = "GhostPulse"
      malware_type        = "Unknown"
      malware_notes       = ""

      signer              = "Samantha Steinmann"
      cert_issuer_short   = "SSL.com"
      cert_issuer         = "SSL.com Code Signing Intermediate CA RSA R1"
      cert_serial         = "79:4a:2d:2f:67:80:8f:7f:c0:e5:ca:4f:34:8e:ae:33"
      cert_thumbprint     = "67baf859a0f9c311c917f4f2fde90b4cd9d24e05"
      cert_valid_from     = "2026-10-25"
      cert_valid_to       = "2027-10-25"

      country             = "US"
      state               = "Ohio"
      locality            = "Hamilton"
      email               = "---"
      rdn_serial_number   = ""

   condition:
      uint16(0) == 0x5a4d and
      for any sig in pe.signatures : (
         sig.issuer contains "SSL.com Code Signing Intermediate CA RSA R1" and
         sig.serial == "79:4a:2d:2f:67:80:8f:7f:c0:e5:ca:4f:34:8e:ae:33"
      )
}
