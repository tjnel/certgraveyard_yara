import "pe"

rule MAL_Compromised_Cert_HijackLoader_SSL_com_6D1C3FD444DE0BEE8E248E1ADF69BF99 {
   meta:
      description         = "Detects HijackLoader with compromised cert (SSL.com)"
      author              = "TNEL (https://github.com/tjnel/certgraveyard_yara)"
      reference           = "https://certgraveyard.org"
      date                = "2026-12-06"
      version             = "1.0"

      hash                = "2b6c2d1c54428f0e603e9f7585e839a58a9df74bd8b28fd94f49fe0cd9ac84c8"
      malware             = "HijackLoader"
      malware_type        = "Unknown"
      malware_notes       = ""

      signer              = "CHRISTOPHER SCHWAB"
      cert_issuer_short   = "SSL.com"
      cert_issuer         = "SSL.com Code Signing Intermediate CA RSA R1"
      cert_serial         = "6d:1c:3f:d4:44:de:0b:ee:8e:24:8e:1a:df:69:bf:99"
      cert_thumbprint     = "38557e73a73b54af4b367252c8eddb2c70df6e40"
      cert_valid_from     = "2026-12-06"
      cert_valid_to       = "2027-12-06"

      country             = "US"
      state               = "Florida"
      locality            = "Zephyrhills"
      email               = "---"
      rdn_serial_number   = ""

   condition:
      uint16(0) == 0x5a4d and
      for any sig in pe.signatures : (
         sig.issuer contains "SSL.com Code Signing Intermediate CA RSA R1" and
         sig.serial == "6d:1c:3f:d4:44:de:0b:ee:8e:24:8e:1a:df:69:bf:99"
      )
}
