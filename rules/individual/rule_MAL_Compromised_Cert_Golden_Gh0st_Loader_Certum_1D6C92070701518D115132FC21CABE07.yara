import "pe"

rule MAL_Compromised_Cert_Golden_Gh0st_Loader_Certum_1D6C92070701518D115132FC21CABE07 {
   meta:
      description         = "Detects Golden Gh0st Loader with compromised cert (Certum)"
      author              = "TNEL (https://github.com/tjnel/certgraveyard_yara)"
      reference           = "https://certgraveyard.org"
      date                = "2026-07-14"
      version             = "1.0"

      hash                = "3393a9fbc62f934c695cd8418eee2da4d9b661a2a05006d07e0498afce7950fb"
      malware             = "Golden Gh0st Loader"
      malware_type        = "Unknown"
      malware_notes       = ""

      signer              = "Wuhan Lianyuanling Digital Technology Co., Ltd"
      cert_issuer_short   = "Certum"
      cert_issuer         = "Certum Extended Validation Code Signing 2021 CA"
      cert_serial         = "1d:6c:92:07:07:01:51:8d:11:51:32:fc:21:ca:be:07"
      cert_thumbprint     = "39e55654ffc1e79a98da668dade4b9011823184f"
      cert_valid_from     = "2026-07-14"
      cert_valid_to       = "2027-07-14"

      country             = "CN"
      state               = "Hubei"
      locality            = "Wuhan"
      email               = "---"
      rdn_serial_number   = ""

   condition:
      uint16(0) == 0x5a4d and
      for any sig in pe.signatures : (
         sig.issuer contains "Certum Extended Validation Code Signing 2021 CA" and
         sig.serial == "1d:6c:92:07:07:01:51:8d:11:51:32:fc:21:ca:be:07"
      )
}
