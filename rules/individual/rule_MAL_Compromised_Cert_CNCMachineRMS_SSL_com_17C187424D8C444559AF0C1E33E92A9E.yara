import "pe"

rule MAL_Compromised_Cert_CNCMachineRMS_SSL_com_17C187424D8C444559AF0C1E33E92A9E {
   meta:
      description         = "Detects CNCMachineRMS with compromised cert (SSL.com)"
      author              = "TNEL (https://github.com/tjnel/certgraveyard_yara)"
      reference           = "https://certgraveyard.org"
      date                = "2026-11-05"
      version             = "1.0"

      hash                = "2d81e829918ee602b59c47ecc2d447c87f0786408c45ee971db1ddeb414fbd84"
      malware             = "CNCMachineRMS"
      malware_type        = "Unknown"
      malware_notes       = ""

      signer              = "Deon Cooper"
      cert_issuer_short   = "SSL.com"
      cert_issuer         = "SSL.com Code Signing Intermediate CA RSA R1"
      cert_serial         = "17:c1:87:42:4d:8c:44:45:59:af:0c:1e:33:e9:2a:9e"
      cert_thumbprint     = "B0337DD79D5379779C525B2BAE47F10E45BE9171"
      cert_valid_from     = "2026-11-05"
      cert_valid_to       = "2027-11-05"

      country             = "US"
      state               = "New Mexico"
      locality            = "Tucumcari"
      email               = "???"
      rdn_serial_number   = ""

   condition:
      uint16(0) == 0x5a4d and
      for any sig in pe.signatures : (
         sig.issuer contains "SSL.com Code Signing Intermediate CA RSA R1" and
         sig.serial == "17:c1:87:42:4d:8c:44:45:59:af:0c:1e:33:e9:2a:9e"
      )
}
