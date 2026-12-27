import "pe"

rule MAL_Compromised_Cert_Golden_Gh0st_Loader_Certum_1E1D629DB7B64E30EBD6FC18124E43DD {
   meta:
      description         = "Detects Golden Gh0st Loader with compromised cert (Certum)"
      author              = "TNEL (https://github.com/tjnel/certgraveyard_yara)"
      reference           = "https://certgraveyard.org"
      date                = "2026-10-19"
      version             = "1.0"

      hash                = "b4468faef11b735afb46cac378483b0d361daaa37750ab43b8fa306ae1f5c47c"
      malware             = "Golden Gh0st Loader"
      malware_type        = "Unknown"
      malware_notes       = ""

      signer              = "Nanjing Xingling Yuchuang Technology Co., Ltd."
      cert_issuer_short   = "Certum"
      cert_issuer         = "Certum Extended Validation Code Signing 2021 CA"
      cert_serial         = "1e:1d:62:9d:b7:b6:4e:30:eb:d6:fc:18:12:4e:43:dd"
      cert_thumbprint     = "bb74e203809dbc04db30f2798fa75bd5d4c3b2dd"
      cert_valid_from     = "2026-10-19"
      cert_valid_to       = "2027-10-19"

      country             = "CN"
      state               = "Jiangsu"
      locality            = "Nanjing"
      email               = "---"
      rdn_serial_number   = ""

   condition:
      uint16(0) == 0x5a4d and
      for any sig in pe.signatures : (
         sig.issuer contains "Certum Extended Validation Code Signing 2021 CA" and
         sig.serial == "1e:1d:62:9d:b7:b6:4e:30:eb:d6:fc:18:12:4e:43:dd"
      )
}
