import "pe"

rule MAL_Compromised_Cert_WailsLoader_SSL_com_6C9B68968256C861005BCECCD630513D {
   meta:
      description         = "Detects WailsLoader with compromised cert (SSL.com)"
      author              = "TNEL (https://github.com/tjnel/certgraveyard_yara)"
      reference           = "https://certgraveyard.org"
      date                = "2026-10-22"
      version             = "1.0"

      hash                = "3577417c393821dacd3dc341f1ad2eb62b3f8ff6a61115e6df418b44a4a4eee4"
      malware             = "WailsLoader"
      malware_type        = "Unknown"
      malware_notes       = ""

      signer              = "021 d.o.o."
      cert_issuer_short   = "SSL.com"
      cert_issuer         = "SSL.com Code Signing Intermediate CA RSA R1"
      cert_serial         = "6c:9b:68:96:82:56:c8:61:00:5b:ce:cc:d6:30:51:3d"
      cert_thumbprint     = "7d6c0599d193bfad7e8df7b7a95e4a3640d4f867"
      cert_valid_from     = "2026-10-22"
      cert_valid_to       = "2027-10-22"

      country             = "HR"
      state               = "Split-Dalmatia County"
      locality            = "Split"
      email               = "---"
      rdn_serial_number   = ""

   condition:
      uint16(0) == 0x5a4d and
      for any sig in pe.signatures : (
         sig.issuer contains "SSL.com Code Signing Intermediate CA RSA R1" and
         sig.serial == "6c:9b:68:96:82:56:c8:61:00:5b:ce:cc:d6:30:51:3d"
      )
}
