import "pe"

rule MAL_Compromised_Cert_ValleyRAT_Certum_1E9F159D471B599237DF5953DCFFD83 {
   meta:
      description         = "Detects ValleyRAT with compromised cert (Certum)"
      author              = "TNEL (https://github.com/tjnel/certgraveyard_yara)"
      reference           = "https://certgraveyard.org"
      date                = "2026-03-19"
      version             = "1.0"

      hash                = "fbc24d481224db39a4a5af717a6eb21daf9cb868c6a60943c17a4dbf14be6522"
      malware             = "ValleyRAT"
      malware_type        = "Unknown"
      malware_notes       = "C2: 134.122.139.114"

      signer              = "四川博信达通讯科技有限公司"
      cert_issuer_short   = "Certum"
      cert_issuer         = "Certum Extended Validation Code Signing 2021 CA"
      cert_serial         = "1e:9f:15:9d:47:1b:59:92:37:df:59:53:dc:ff:d8:3"
      cert_thumbprint     = "1fcde34d64d1c04a734f74a8518dab5d288cf3b3"
      cert_valid_from     = "2026-03-19"
      cert_valid_to       = "2027-03-19"

      country             = "CN"
      state               = "四川"
      locality            = "乐山"
      email               = "---"
      rdn_serial_number   = ""

   condition:
      uint16(0) == 0x5a4d and
      for any sig in pe.signatures : (
         sig.issuer contains "Certum Extended Validation Code Signing 2021 CA" and
         sig.serial == "1e:9f:15:9d:47:1b:59:92:37:df:59:53:dc:ff:d8:3"
      )
}
