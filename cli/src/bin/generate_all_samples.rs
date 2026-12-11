#![allow(clippy::indexing_slicing, clippy::unwrap_used, clippy::expect_used)]

/// Comprehensive test sample generator for DCAP quote verification
/// Generates samples in the correct directory structure with quote.bin, collateral.json, and expected.json
use anyhow::{Context, Result};
use dcap_qvl::{quote::*, INTEL_QE_VENDOR_ID};
use ring::rand::SystemRandom;
use ring::signature::{EcdsaKeyPair, KeyPair, ECDSA_P256_SHA256_FIXED_SIGNING};
use scale::Encode;
use serde_json::json;
use std::fs;
use std::path::{Path, PathBuf};

const CERT_DIR: &str = "test_data/certs";
const SAMPLES_DIR: &str = "test_data/samples";

type CollateralModifier = Box<dyn Fn(&mut serde_json::Value) -> Result<()>>;

/// Turns the collateral into TDX TCB Info whose module identity `TDX_01`
/// expects `mrsigner` and has the given `(isvsvn, tcbStatus)` module TCB levels.
fn tdx_collateral_with_module(
    mrsigner: [u8; 48],
    module_levels: &'static [(u8, &'static str)],
) -> CollateralModifier {
    Box::new(move |collateral| {
        let mut tcb: serde_json::Value =
            serde_json::from_str(collateral["tcb_info"].as_str().context("tcb_info")?)?;
        tcb["version"] = json!(3);
        tcb["id"] = json!("TDX");
        for level in tcb["tcbLevels"].as_array_mut().context("tcbLevels")? {
            // Above the quote's module ISVSVN (1): with a non-zero module version
            // the module SVNs are appraised by the module identity only.
            level["tcb"]["tdxtcbcomponents"] = make_tcb_components(&[2]);
        }
        tcb["tdxModule"] = json!({
            "mrsigner": hex::encode([0x02u8; 48]),
            "attributes": hex::encode([0u8; 8]),
            "attributesMask": hex::encode([0u8; 8]),
        });
        tcb["tdxModuleIdentities"] = json!([{
            "id": "TDX_01",
            "mrsigner": hex::encode(mrsigner),
            "attributes": hex::encode([0u8; 8]),
            "attributesMask": hex::encode([0u8; 8]),
            "tcbLevels": module_levels.iter().map(|(isvsvn, status)| json!({
                "tcb": { "isvsvn": isvsvn },
                "tcbDate": tcb["issueDate"].clone(),
                "tcbStatus": status,
                "advisoryIDs": [],
            })).collect::<Vec<_>>(),
        }]);
        let new_tcb_info = serde_json::to_string(&tcb)?;
        let key_pair = load_private_key(&format!("{}/tcb_signing.pkcs8.key", CERT_DIR))?;
        let tcb_signature = sign_data(&key_pair, new_tcb_info.as_bytes())?;
        collateral["tcb_info"] = json!(new_tcb_info);
        collateral["tcb_info_signature"] = json!(hex::encode(tcb_signature));
        update_qe_identity(collateral, "TD_QE", 2)
    })
}

struct TestSample {
    name: String,
    description: String,
    should_succeed: bool,
    expected_error: Option<String>,
    /// Status a successful verification must report, if checked
    expected_status: Option<&'static str>,
    quote_generator: Box<dyn Fn() -> Result<Vec<u8>>>,
    collateral_modifier: Option<CollateralModifier>,
}

fn load_private_key(path: &str) -> Result<EcdsaKeyPair> {
    let pem = fs::read_to_string(path)?;
    let der = pem
        .lines()
        .filter(|line| !line.starts_with("-----"))
        .collect::<String>();
    use base64::Engine;
    let der_bytes = base64::engine::general_purpose::STANDARD.decode(&der)?;
    let rng = SystemRandom::new();
    EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &der_bytes, &rng)
        .map_err(|e| anyhow::anyhow!("Failed to parse private key: {:?}", e))
}

fn generate_attestation_key_pair() -> Result<EcdsaKeyPair> {
    let rng = SystemRandom::new();
    let attestation_pkcs8 =
        ring::signature::EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &rng)
            .map_err(|e| anyhow::anyhow!("Failed to generate PKCS8: {:?}", e))?;
    EcdsaKeyPair::from_pkcs8(
        &ECDSA_P256_SHA256_FIXED_SIGNING,
        attestation_pkcs8.as_ref(),
        &rng,
    )
    .map_err(|e| anyhow::anyhow!("Failed to create key pair from PKCS8: {:?}", e))
}

fn sign_data(key_pair: &EcdsaKeyPair, data: &[u8]) -> Result<[u8; 64]> {
    let rng = SystemRandom::new();
    let signature = key_pair
        .sign(&rng, data)
        .map_err(|e| anyhow::anyhow!("Failed to sign: {:?}", e))?;
    let sig_bytes = signature.as_ref();
    let mut result = [0u8; 64];
    result.copy_from_slice(&sig_bytes[..64]);
    Ok(result)
}

fn fake_signature_rs_eq_1() -> [u8; 64] {
    let mut sig = [0u8; 64];
    sig[31] = 1;
    sig[63] = 1;
    sig
}

/// Generate a JSON array of 16 tcbcomponents with specified SVN values
/// Any unspecified values are padded with zeros
fn make_tcb_components(svns: &[u8]) -> serde_json::Value {
    let mut components = Vec::with_capacity(16);
    for i in 0..16 {
        let svn = svns.get(i).copied().unwrap_or(0);
        components.push(json!({"svn": svn}));
    }
    json!(components)
}

fn create_sgx_header(version: u16, attestation_key_type: u16, tee_type: u32) -> Header {
    Header {
        version,
        attestation_key_type,
        tee_type,
        qe_svn: 1,
        pce_svn: 1,
        qe_vendor_id: INTEL_QE_VENDOR_ID,
        user_data: [0u8; 20],
    }
}

fn create_sgx_report(debug: bool) -> EnclaveReport {
    let mut attributes = [0u8; 16];
    if debug {
        attributes[0] = 0x02; // Set debug flag
    }
    EnclaveReport {
        cpu_svn: [1u8; 16],
        misc_select: 0,
        reserved1: [0u8; 28],
        attributes,
        mr_enclave: [0u8; 32],
        reserved2: [0u8; 32],
        mr_signer: [0u8; 32],
        reserved3: [0u8; 96],
        isv_prod_id: 0,
        isv_svn: 0,
        reserved4: [0u8; 60],
        report_data: [0u8; 64],
    }
}

fn create_tdx_report() -> TDReport10 {
    // TD attributes: bit 28 (SEPT_VE_DISABLE) must be set
    // Byte 3, bit 4 = 0x10
    let mut td_attributes = [0u8; 8];
    td_attributes[3] = 0x10; // SEPT_VE_DISABLE enabled

    TDReport10 {
        tee_tcb_svn: [1u8; 16],
        mr_seam: [0x01; 48],
        mr_signer_seam: [0x02; 48],
        seam_attributes: [0u8; 8],
        td_attributes,
        xfam: [0u8; 8],
        mr_td: [0x03; 48],
        mr_config_id: [0x04; 48],
        mr_owner: [0x05; 48],
        mr_owner_config: [0x06; 48],
        rt_mr0: [0x07; 48],
        rt_mr1: [0x08; 48],
        rt_mr2: [0x09; 48],
        rt_mr3: [0x0A; 48],
        report_data: [0u8; 64],
    }
}

fn generate_base_quote(version: u16, key_type: u16, debug: bool) -> Result<Vec<u8>> {
    generate_base_quote_with_header(create_sgx_header(version, key_type, 0), debug)
}

fn generate_base_quote_with_header(header: Header, debug: bool) -> Result<Vec<u8>> {
    let version = header.version;
    let report = create_sgx_report(debug);

    // Load PCK certificate chain (PCK + Root CA)
    // Note: Our test certs don't have Intel extension, which is expected
    // The "missing Intel extension" error is a valid test case
    let pck_cert = fs::read_to_string(format!("{}/pck.pem", CERT_DIR))
        .unwrap_or_else(|_| String::from("DUMMY_CERT"));
    let root_cert = fs::read_to_string(format!("{}/root_ca.pem", CERT_DIR))
        .unwrap_or_else(|_| String::from("DUMMY_CERT"));
    let pck_chain_for_quote = format!("{}{}", pck_cert, root_cert);

    // Load PCK private key for signing
    let pck_key_path = &format!("{}/pck.pkcs8.key", CERT_DIR);
    let pck_key_pair = load_private_key(pck_key_path)?;

    // Generate attestation key pair
    let attestation_key_pair = generate_attestation_key_pair()?;

    // Get public key (skip 0x04 prefix, take 64 bytes)
    let attestation_public_key = attestation_key_pair.public_key().as_ref();
    let mut ecdsa_attestation_key = [0u8; 64];
    // Ring public key format: 0x04 || x (32 bytes) || y (32 bytes)
    ecdsa_attestation_key.copy_from_slice(&attestation_public_key[1..65]);

    // Create auth data
    let qe_auth_data = vec![0u8; 32];

    // Calculate QE hash (attestation_key + qe_auth_data)
    let mut qe_hash_data = [0u8; 96]; // 64 + 32
    qe_hash_data[0..64].copy_from_slice(&ecdsa_attestation_key);
    qe_hash_data[64..].copy_from_slice(&qe_auth_data);
    let qe_hash = ring::digest::digest(&ring::digest::SHA256, &qe_hash_data);

    // Create QE report with correct hash in report_data
    let mut qe_report_data = create_sgx_report(false);
    qe_report_data.report_data[0..32].copy_from_slice(qe_hash.as_ref());
    let qe_report_bytes = qe_report_data.encode();
    let mut qe_report = [0u8; 384];
    qe_report[..qe_report_bytes.len()].copy_from_slice(&qe_report_bytes);

    // Sign QE report with PCK key
    let qe_report_signature = sign_data(&pck_key_pair, &qe_report)?;

    // Create minimal auth data
    let auth_data = if version >= 4 {
        let certification_data = CertificationData {
            cert_type: 5,
            body: Data::<u32>::new(pck_chain_for_quote.clone().into_bytes()),
        };
        let qe_report_data = QEReportCertificationData {
            qe_report,
            qe_report_signature,
            qe_auth_data: Data::<u16>::new(qe_auth_data.clone()),
            certification_data,
        };

        // Sign the quote with attestation key (header + report)
        let mut signed_data = header.encode();
        signed_data.extend_from_slice(&report.encode());
        let ecdsa_signature = sign_data(&attestation_key_pair, &signed_data)?;

        AuthData::V4(AuthDataV4 {
            ecdsa_signature,
            ecdsa_attestation_key,
            certification_data: CertificationData {
                cert_type: 5,
                body: Data::<u32>::new(vec![]),
            },
            qe_report_data,
        })
    } else {
        let certification_data = CertificationData {
            cert_type: 5,
            body: Data::<u32>::new(pck_chain_for_quote.into_bytes()),
        };

        // Sign the quote with attestation key (header + report)
        let mut signed_data = header.encode();
        signed_data.extend_from_slice(&report.encode());
        let ecdsa_signature = sign_data(&attestation_key_pair, &signed_data)?;

        AuthData::V3(AuthDataV3 {
            ecdsa_signature,
            ecdsa_attestation_key,
            qe_report,
            qe_report_signature,
            qe_auth_data: Data::<u16>::new(qe_auth_data),
            certification_data,
        })
    };

    let quote = Quote {
        header,
        report: Report::SgxEnclave(report),
        auth_data,
    };

    Ok(quote.encode())
}

fn generate_tdx_quote_v4() -> Result<Vec<u8>> {
    generate_tdx_quote(4, Report::TD10(create_tdx_report()))
}

/// A v4 TDX quote with the given TD attribute bits set on top of SEPT_VE_DISABLE.
fn generate_tdx_quote_with_td_attributes(bits: &[u32]) -> Result<Vec<u8>> {
    let mut report = create_tdx_report();
    let mut attributes = u64::from_le_bytes(report.td_attributes);
    for bit in bits {
        attributes |= 1 << bit;
    }
    report.td_attributes = attributes.to_le_bytes();
    generate_tdx_quote(4, Report::TD10(report))
}

/// A v5 TD 1.5 quote whose current TCB (TEE_TCB_SVN2) is `tee_tcb_svn2`.
fn generate_tdx_quote_v5(tee_tcb_svn2: [u8; 16]) -> Result<Vec<u8>> {
    let report = TDReport15 {
        base: create_tdx_report(),
        tee_tcb_svn2,
        mr_service_td: [0u8; 48],
    };
    generate_tdx_quote(5, Report::TD15(report))
}

fn generate_tdx_quote(version: u16, report: Report) -> Result<Vec<u8>> {
    let header = create_sgx_header(version, 2, 0x00000081); // TEE_TYPE_TDX = 0x81

    // Load PCK certificate chain
    let pck_cert = fs::read_to_string(format!("{}/pck.pem", CERT_DIR))
        .unwrap_or_else(|_| String::from("DUMMY_CERT"));
    let root_cert = fs::read_to_string(format!("{}/root_ca.pem", CERT_DIR))
        .unwrap_or_else(|_| String::from("DUMMY_CERT"));
    let pck_chain_for_quote = format!("{}{}", pck_cert, root_cert);

    // Load PCK private key for signing
    let pck_key_path = &format!("{}/pck.pkcs8.key", CERT_DIR);
    let pck_key_pair = load_private_key(pck_key_path)?;

    // Generate attestation key pair
    let attestation_key_pair = generate_attestation_key_pair()?;

    // Get public key
    let attestation_public_key = attestation_key_pair.public_key().as_ref();
    let mut ecdsa_attestation_key = [0u8; 64];
    ecdsa_attestation_key.copy_from_slice(&attestation_public_key[1..65]);

    // Create auth data
    let qe_auth_data = vec![0u8; 32];

    // Calculate QE hash
    let mut qe_hash_data = [0u8; 96];
    qe_hash_data[0..64].copy_from_slice(&ecdsa_attestation_key);
    qe_hash_data[64..].copy_from_slice(&qe_auth_data);
    let qe_hash = ring::digest::digest(&ring::digest::SHA256, &qe_hash_data);

    // Create QE report with correct hash
    let mut qe_report_data = create_sgx_report(false);
    qe_report_data.report_data[0..32].copy_from_slice(qe_hash.as_ref());
    let qe_report_bytes = qe_report_data.encode();
    let mut qe_report = [0u8; 384];
    qe_report[..qe_report_bytes.len()].copy_from_slice(&qe_report_bytes);

    // Sign QE report with PCK key
    let qe_report_signature = sign_data(&pck_key_pair, &qe_report)?;

    // Create auth data v4 with nested structure
    let qe_report_data = QEReportCertificationData {
        qe_report,
        qe_report_signature,
        qe_auth_data: Data::<u16>::new(qe_auth_data.clone()),
        certification_data: CertificationData {
            cert_type: 5,
            body: Data::<u32>::new(pck_chain_for_quote.into_bytes()),
        },
    };

    let mut quote = Quote {
        header,
        report,
        auth_data: AuthData::V4(AuthDataV4 {
            ecdsa_signature: [0u8; 64],
            ecdsa_attestation_key,
            certification_data: CertificationData {
                cert_type: 5,
                body: Data::<u32>::new(vec![]), // Empty for v4
            },
            qe_report_data,
        }),
    };

    // Sign the quote with attestation key (header + body)
    let signature = sign_data(
        &attestation_key_pair,
        &quote.encode()[..quote.signed_length()],
    )?;
    if let AuthData::V4(auth_data) = &mut quote.auth_data {
        auth_data.ecdsa_signature = signature;
    }
    Ok(quote.encode())
}

/// Generate a quote with debug flag set in the QE report
fn generate_quote_with_debug_qe() -> Result<Vec<u8>> {
    let header = create_sgx_header(3, 2, 0);
    let report = create_sgx_report(false);

    // Load PCK certificate chain
    let pck_cert = fs::read_to_string(format!("{}/pck.pem", CERT_DIR))
        .unwrap_or_else(|_| String::from("DUMMY_CERT"));
    let root_cert = fs::read_to_string(format!("{}/root_ca.pem", CERT_DIR))
        .unwrap_or_else(|_| String::from("DUMMY_CERT"));
    let pck_chain_for_quote = format!("{}{}", pck_cert, root_cert);

    // Load PCK private key for signing
    let pck_key_path = &format!("{}/pck.pkcs8.key", CERT_DIR);
    let pck_key_pair = load_private_key(pck_key_path)?;

    // Generate attestation key pair
    let rng = SystemRandom::new();
    let attestation_pkcs8 =
        ring::signature::EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &rng)
            .map_err(|e| anyhow::anyhow!("{:?}", e))?;
    let attestation_key_pair = EcdsaKeyPair::from_pkcs8(
        &ECDSA_P256_SHA256_FIXED_SIGNING,
        attestation_pkcs8.as_ref(),
        &rng,
    )
    .map_err(|e| anyhow::anyhow!("{:?}", e))?;

    // Get public key
    let attestation_public_key = attestation_key_pair.public_key().as_ref();
    let mut ecdsa_attestation_key = [0u8; 64];
    ecdsa_attestation_key.copy_from_slice(&attestation_public_key[1..65]);

    // Create auth data
    let qe_auth_data = vec![0u8; 32];

    // Calculate QE hash
    let mut qe_hash_data = [0u8; 96];
    qe_hash_data[0..64].copy_from_slice(&ecdsa_attestation_key);
    qe_hash_data[64..].copy_from_slice(&qe_auth_data);
    let qe_hash = ring::digest::digest(&ring::digest::SHA256, &qe_hash_data);

    // Create QE report with DEBUG FLAG SET (true)
    let mut qe_report_data = create_sgx_report(true);
    qe_report_data.report_data[0..32].copy_from_slice(qe_hash.as_ref());
    let qe_report_bytes = qe_report_data.encode();
    let mut qe_report = [0u8; 384];
    qe_report[..qe_report_bytes.len()].copy_from_slice(&qe_report_bytes);

    // Sign QE report with PCK key
    let qe_report_signature = sign_data(&pck_key_pair, &qe_report)?;

    // Create certification data
    let certification_data = CertificationData {
        cert_type: 5,
        body: Data::<u32>::new(pck_chain_for_quote.into_bytes()),
    };

    // Sign the quote with attestation key (header + report)
    let mut signed_data = header.encode();
    signed_data.extend_from_slice(&report.encode());
    let ecdsa_signature = sign_data(&attestation_key_pair, &signed_data)?;

    let auth_data = AuthData::V3(AuthDataV3 {
        ecdsa_signature,
        ecdsa_attestation_key,
        qe_report,
        qe_report_signature,
        qe_auth_data: Data::<u16>::new(qe_auth_data),
        certification_data,
    });

    let quote = Quote {
        header,
        report: Report::SgxEnclave(report),
        auth_data,
    };

    Ok(quote.encode())
}

fn generate_invalid_quote() -> Result<Vec<u8>> {
    Ok(vec![0xFF; 100]) // Invalid binary data
}

fn generate_truncated_quote() -> Result<Vec<u8>> {
    Ok(vec![0x03, 0x00, 0x02, 0x00]) // Only 4 bytes
}

/// Generate a quote with cert_type 3 (encrypted PPID).
/// The quote contains encrypted PPID parameters instead of PCK certificate chain.
/// The PCK certificate chain must be provided via collateral.pck_certificate_chain.
fn generate_cert_type_3_quote() -> Result<Vec<u8>> {
    let header = create_sgx_header(3, 2, 0);
    let report = create_sgx_report(false);

    // Generate attestation key pair
    let attestation_key_pair = generate_attestation_key_pair()?;

    // Get public key
    let attestation_public_key = attestation_key_pair.public_key().as_ref();
    let mut ecdsa_attestation_key = [0u8; 64];
    ecdsa_attestation_key.copy_from_slice(&attestation_public_key[1..65]);

    // Create auth data
    let qe_auth_data = vec![0u8; 32];

    // Calculate QE hash (attestation_key + qe_auth_data)
    let mut qe_hash_data = [0u8; 96]; // 64 + 32
    qe_hash_data[0..64].copy_from_slice(&ecdsa_attestation_key);
    qe_hash_data[64..].copy_from_slice(&qe_auth_data);
    let qe_hash = ring::digest::digest(&ring::digest::SHA256, &qe_hash_data);

    // Create QE report with correct hash in report_data
    let mut qe_report_data = create_sgx_report(false);
    qe_report_data.report_data[0..32].copy_from_slice(qe_hash.as_ref());
    let qe_report_bytes = qe_report_data.encode();
    let mut qe_report = [0u8; 384];
    qe_report[..qe_report_bytes.len()].copy_from_slice(&qe_report_bytes);

    // Load PCK private key for signing QE report
    let pck_key_path = &format!("{}/pck.pkcs8.key", CERT_DIR);
    let pck_key_pair = load_private_key(pck_key_path)?;

    // Sign QE report with PCK key
    let qe_report_signature = sign_data(&pck_key_pair, &qe_report)?;

    // Create encrypted PPID certification data (cert_type 3)
    // Format: encrypted_ppid (384 bytes for RSA-3072) + cpusvn (16) + pcesvn (2) + pceid (2)
    let encrypted_ppid = vec![0xAB; 384]; // Dummy encrypted PPID
    let mut cert_body = encrypted_ppid;
    cert_body.extend_from_slice(&[1u8; 16]); // cpusvn
    cert_body.extend_from_slice(&1u16.to_le_bytes()); // pcesvn
    cert_body.extend_from_slice(&[0u8, 1u8]); // pceid

    let certification_data = CertificationData {
        cert_type: 3, // PCK_ID_ENCRYPTED_PPID_3072
        body: Data::<u32>::new(cert_body),
    };

    // Sign the quote with attestation key (header + report)
    let mut signed_data = header.encode();
    signed_data.extend_from_slice(&report.encode());
    let ecdsa_signature = sign_data(&attestation_key_pair, &signed_data)?;

    let auth_data = AuthData::V3(AuthDataV3 {
        ecdsa_signature,
        ecdsa_attestation_key,
        qe_report,
        qe_report_signature,
        qe_auth_data: Data::<u16>::new(qe_auth_data),
        certification_data,
    });

    let quote = Quote {
        header,
        report: Report::SgxEnclave(report),
        auth_data,
    };

    Ok(quote.encode())
}

fn generate_base_collateral() -> Result<serde_json::Value> {
    // Load certificate chains
    let tcb_chain =
        fs::read_to_string(format!("{}/tcb_chain.pem", CERT_DIR)).unwrap_or_else(|_| {
            String::from("-----BEGIN CERTIFICATE-----\nDUMMY\n-----END CERTIFICATE-----\n")
        });
    // The PCK CRL is signed by the TCB Signing CA, not by the end-entity
    // TCB signer used for TCB Info and QE Identity signatures.
    let pck_crl_issuer_chain = ["tcb_signing_ca.pem", "root_ca.pem"]
        .into_iter()
        .map(|name| fs::read_to_string(format!("{}/{}", CERT_DIR, name)))
        .collect::<Result<String, _>>()
        .unwrap_or_else(|_| {
            String::from("-----BEGIN CERTIFICATE-----\nDUMMY\n-----END CERTIFICATE-----\n")
        });

    // Load CRLs
    let root_crl = fs::read(format!("{}/root_ca.crl.der", CERT_DIR))
        .unwrap_or_else(|_| vec![0x30, 0x81, 0x00]); // Minimal ASN.1
    let pck_crl =
        fs::read(format!("{}/pck.crl.der", CERT_DIR)).unwrap_or_else(|_| vec![0x30, 0x81, 0x00]);

    // Create TCB info
    let tcb_info = json!({
        "id": "SGX",
        "version": 3,
        "issueDate": "2024-01-01T00:00:00Z",
        "nextUpdate": "2099-12-31T23:59:59Z",
        "fmspc": "00906EA10000",
        "pceId": "0000",
        "tcbType": 0,
        "tcbEvaluationDataNumber": 12,
        "tcbLevels": [{
            "tcb": {
                "sgxtcbcomponents": [
                    {"svn": 0}, {"svn": 0}, {"svn": 0}, {"svn": 0},
                    {"svn": 0}, {"svn": 0}, {"svn": 0}, {"svn": 0},
                    {"svn": 0}, {"svn": 0}, {"svn": 0}, {"svn": 0},
                    {"svn": 0}, {"svn": 0}, {"svn": 0}, {"svn": 0}
                ],
                "pcesvn": 0
            },
            "tcbDate": "2024-01-01T00:00:00Z",
            "tcbStatus": "UpToDate"
        }]
    });

    let tcb_info_json = serde_json::to_string(&tcb_info)?;

    // Sign TCB info with real signature
    let key_path = &format!("{}/tcb_signing.pkcs8.key", CERT_DIR);
    let key_pair = load_private_key(key_path)?;
    let tcb_signature = sign_data(&key_pair, tcb_info_json.as_bytes())?;

    // Create QE Identity matching the QE report we generate
    let qe_identity = json!({
        "id": "QE",
        "version": 2,
        "issueDate": "2024-01-01T00:00:00Z",
        "nextUpdate": "2099-12-31T23:59:59Z",
        "tcbEvaluationDataNumber": 17,
        "miscselect": "00000000",
        "miscselectMask": "FFFFFFFF",
        "attributes": "00000000000000000000000000000000",
        "attributesMask": "00000000000000000000000000000000",
        "mrsigner": "0000000000000000000000000000000000000000000000000000000000000000",
        "isvprodid": 0,
        "tcbLevels": [{
            "tcb": { "isvsvn": 0 },
            "tcbDate": "2024-01-01T00:00:00Z",
            "tcbStatus": "UpToDate",
            "advisoryIDs": []
        }]
    });
    let qe_identity_json = serde_json::to_string(&qe_identity)?;

    // Sign QE identity with real signature
    let qe_identity_signature = sign_data(&key_pair, qe_identity_json.as_bytes())?;

    Ok(json!({
        "pck_crl_issuer_chain": pck_crl_issuer_chain,
        "root_ca_crl": hex::encode(&root_crl),
        "pck_crl": hex::encode(&pck_crl),
        "tcb_info_issuer_chain": tcb_chain.clone(),
        "tcb_info": tcb_info_json,
        "tcb_info_signature": hex::encode(tcb_signature),
        "qe_identity_issuer_chain": tcb_chain,
        "qe_identity": qe_identity_json,
        "qe_identity_signature": hex::encode(qe_identity_signature)
    }))
}

fn update_qe_identity(collateral: &mut serde_json::Value, id: &str, version: u8) -> Result<()> {
    if let Some(qe_str) = collateral["qe_identity"].as_str() {
        let mut qe_identity = serde_json::from_str::<serde_json::Value>(qe_str)?;
        qe_identity["id"] = json!(id);
        qe_identity["version"] = json!(version);
        let new_qe_identity = serde_json::to_string(&qe_identity)?;

        let key_path = &format!("{}/tcb_signing.pkcs8.key", CERT_DIR);
        let key_pair = load_private_key(key_path)?;
        let qe_identity_signature = sign_data(&key_pair, new_qe_identity.as_bytes())?;

        collateral["qe_identity"] = json!(new_qe_identity);
        collateral["qe_identity_signature"] = json!(hex::encode(qe_identity_signature));
    }
    Ok(())
}

/// Applies `modify` to the signed JSON `field` of the collateral and re-signs it.
fn resign_collateral_json(
    collateral: &mut serde_json::Value,
    field: &str,
    modify: impl FnOnce(&mut serde_json::Value),
) -> Result<()> {
    let mut value: serde_json::Value =
        serde_json::from_str(collateral[field].as_str().context("field")?)?;
    modify(&mut value);
    let json = serde_json::to_string(&value)?;
    let key_pair = load_private_key(&format!("{}/tcb_signing.pkcs8.key", CERT_DIR))?;
    collateral[format!("{field}_signature")] =
        json!(hex::encode(sign_data(&key_pair, json.as_bytes())?));
    collateral[field] = json!(json);
    Ok(())
}

fn create_sample_directory(name: &str) -> Result<PathBuf> {
    let dir = Path::new(SAMPLES_DIR).join(name);
    fs::create_dir_all(&dir)?;
    Ok(dir)
}

fn write_sample(sample: &TestSample) -> Result<()> {
    let dir = create_sample_directory(&sample.name)?;

    // Generate and write quote.bin
    let quote_data = (sample.quote_generator)()?;
    fs::write(dir.join("quote.bin"), &quote_data)?;

    // Generate and write collateral.json
    let mut collateral = generate_base_collateral()?;
    if let Some(modifier) = &sample.collateral_modifier {
        modifier(&mut collateral)?;
    }
    fs::write(
        dir.join("collateral.json"),
        serde_json::to_string_pretty(&collateral)?,
    )?;

    // Write expected.json
    let expected = json!({
        "should_succeed": sample.should_succeed,
        "description": sample.description,
        "expected_error": sample.expected_error.as_deref().unwrap_or(""),
        "expected_status": sample.expected_status.unwrap_or("")
    });
    fs::write(
        dir.join("expected.json"),
        serde_json::to_string_pretty(&expected)?,
    )?;

    let status = if sample.should_succeed { "✓" } else { "✗" };
    println!("  {} {}: {}", status, sample.name, sample.description);

    Ok(())
}

fn main() -> Result<()> {
    println!("=== Generating Comprehensive Test Samples ===\n");

    // Create samples directory
    fs::create_dir_all(SAMPLES_DIR)?;

    // Check if certificates exist
    if !Path::new(CERT_DIR).exists() {
        println!("Error: Test certificates not found at {}", CERT_DIR);
        println!("Please run: ./tests/generate_test_certs.sh");
        std::process::exit(1);
    }

    let mut samples = vec![];

    // Category 1: Valid quotes
    println!("Category 1: Valid quotes");
    samples.push(TestSample {
        name: "valid_sgx_v3".to_string(),
        description: "Valid SGX quote v3".to_string(),
        should_succeed: true,
        expected_error: None,
        expected_status: None,
        quote_generator: Box::new(|| generate_base_quote(3, 2, false)),
        collateral_modifier: None,
    });

    samples.push(TestSample {
        name: "invalid_sgx_v4".to_string(),
        description: "Invalid SGX quote v4 (v4/v5 are TDX only)".to_string(),
        should_succeed: false,
        expected_error: Some("SGX TEE quote must have version 3".to_string()),
        expected_status: None,
        quote_generator: Box::new(|| generate_base_quote(4, 2, false)),
        collateral_modifier: None,
    });

    samples.push(TestSample {
        name: "valid_tdx_v4".to_string(),
        description: "Valid TDX quote v4".to_string(),
        should_succeed: true,
        expected_error: None,
        expected_status: None,
        quote_generator: Box::new(generate_tdx_quote_v4),
        collateral_modifier: Some(tdx_collateral_with_module([0x02; 48], &[(1, "UpToDate")])),
    });

    samples.push(TestSample {
        name: "invalid_quote_v5".to_string(),
        description: "Invalid SGX quote v5 format (v5 header with v3 auth data)".to_string(),
        should_succeed: false,
        // Quote v5 with v3 auth data causes auth data version mismatch
        expected_error: Some("Verification failed".to_string()),
        expected_status: None,
        quote_generator: Box::new(|| generate_base_quote(5, 2, false)),
        collateral_modifier: None,
    });

    // Category 1b: TDX error samples
    println!("\nCategory 1b: TDX error samples");

    samples.push(TestSample {
        name: "tdx_missing_components".to_string(),
        description: "TDX quote with missing tdxtcbcomponents in TCB info".to_string(),
        should_succeed: false,
        expected_error: Some("TDX component count mismatch".to_string()),
        expected_status: None,
        quote_generator: Box::new(generate_tdx_quote_v4),
        collateral_modifier: Some(Box::new(|collateral| {
            // TDX TCB info without tdxtcbcomponents
            if let Some(tcb_str) = collateral["tcb_info"].as_str() {
                if let Ok(mut tcb) = serde_json::from_str::<serde_json::Value>(tcb_str) {
                    tcb["version"] = json!(3);
                    tcb["id"] = json!("TDX");
                    // Don't add tdxtcbcomponents - this will cause the error
                    let new_tcb_info = serde_json::to_string(&tcb)?;

                    let key_path = &format!("{}/tcb_signing.pkcs8.key", CERT_DIR);
                    let key_pair = load_private_key(key_path)?;
                    let tcb_signature = sign_data(&key_pair, new_tcb_info.as_bytes())?;

                    collateral["tcb_info"] = json!(new_tcb_info);
                    collateral["tcb_info_signature"] = json!(hex::encode(tcb_signature));
                }
            }
            update_qe_identity(collateral, "TD_QE", 2)?;
            Ok(())
        })),
    });

    samples.push(TestSample {
        name: "tdx_qe_identity_id_mismatch".to_string(),
        description: "TDX quote with SGX QE Identity".to_string(),
        should_succeed: false,
        expected_error: Some(
            "Unsupported QE Identity id/version for the quote TEE type".to_string(),
        ),
        expected_status: None,
        quote_generator: Box::new(generate_tdx_quote_v4),
        collateral_modifier: Some(Box::new(|collateral| {
            // Ensure TDX TCB info has TDX components and module identity
            if let Some(tcb_str) = collateral["tcb_info"].as_str() {
                if let Ok(mut tcb) = serde_json::from_str::<serde_json::Value>(tcb_str) {
                    tcb["version"] = json!(3);
                    tcb["id"] = json!("TDX");
                    if let Some(tcb_levels) = tcb["tcbLevels"].as_array_mut() {
                        for level in tcb_levels.iter_mut() {
                            if let Some(tcb_obj) = level["tcb"].as_object_mut() {
                                tcb_obj.insert(
                                    "tdxtcbcomponents".to_string(),
                                    make_tcb_components(&[]),
                                );
                            }
                        }
                    }
                    tcb["tdxModule"] = json!({
                        "mrsigner": hex::encode([0x02u8; 48]),
                        "attributes": hex::encode([0u8; 8]),
                        "attributesMask": hex::encode([0u8; 8]),
                    });
                    tcb["tdxModuleIdentities"] = json!([{
                        "id": "TDX_01",
                        "mrsigner": hex::encode([0x02u8; 48]),
                        "attributes": hex::encode([0u8; 8]),
                        "attributesMask": hex::encode([0u8; 8]),
                        "tcbLevels": [{
                            "tcb": { "isvsvn": 1 },
                            "tcbDate": tcb["issueDate"].clone(),
                            "tcbStatus": "UpToDate",
                            "advisoryIDs": [],
                        }],
                    }]);
                    let new_tcb_info = serde_json::to_string(&tcb)?;
                    let key_path = &format!("{}/tcb_signing.pkcs8.key", CERT_DIR);
                    let key_pair = load_private_key(key_path)?;
                    let tcb_signature = sign_data(&key_pair, new_tcb_info.as_bytes())?;
                    collateral["tcb_info"] = json!(new_tcb_info);
                    collateral["tcb_info_signature"] = json!(hex::encode(tcb_signature));
                }
            }

            // Force QE identity to SGX QE for a TDX quote
            update_qe_identity(collateral, "QE", 2)?;
            Ok(())
        })),
    });

    samples.push(TestSample {
        name: "tdx_module_mrsigner_mismatch".to_string(),
        description: "TDX quote whose MRSIGNERSEAM differs from the module identity".to_string(),
        should_succeed: false,
        expected_error: Some("TDX module MRSIGNER mismatch".to_string()),
        expected_status: None,
        quote_generator: Box::new(generate_tdx_quote_v4),
        collateral_modifier: Some(tdx_collateral_with_module([0x03; 48], &[(1, "UpToDate")])),
    });

    samples.push(TestSample {
        name: "tdx_module_isvsvn_too_low".to_string(),
        description: "TDX quote whose module ISVSVN is below every module TCB level".to_string(),
        should_succeed: false,
        expected_error: Some("is below minimum required from TDX module TCB levels".to_string()),
        expected_status: None,
        quote_generator: Box::new(generate_tdx_quote_v4),
        collateral_modifier: Some(tdx_collateral_with_module([0x02; 48], &[(2, "UpToDate")])),
    });

    samples.push(TestSample {
        name: "valid_tdx_v5_td15".to_string(),
        description: "Valid TDX quote v5 with a TD 1.5 report".to_string(),
        should_succeed: true,
        expected_error: None,
        expected_status: None,
        quote_generator: Box::new(|| generate_tdx_quote_v5([1; 16])),
        collateral_modifier: Some(tdx_collateral_with_module([0x02; 48], &[(1, "UpToDate")])),
    });

    samples.push(TestSample {
        name: "tdx_td15_svn2_unappraisable".to_string(),
        description: "TD 1.5 quote whose current module ISVSVN (TEE_TCB_SVN2) is below every module TCB level".to_string(),
        should_succeed: false,
        expected_error: Some("Failed to evaluate the current TDX TCB (TEE_TCB_SVN2)".to_string()),
        expected_status: None,
        quote_generator: Box::new(|| {
            let mut tee_tcb_svn2 = [1; 16];
            tee_tcb_svn2[0] = 0;
            generate_tdx_quote_v5(tee_tcb_svn2)
        }),
        collateral_modifier: Some(tdx_collateral_with_module([0x02; 48], &[(1, "UpToDate")])),
    });

    // Launched with module ISVSVN 1 (OutOfDate), currently running ISVSVN 2 (UpToDate).
    samples.push(TestSample {
        name: "tdx_td15_relaunch_advised".to_string(),
        description: "TD 1.5 quote launched with an out-of-date module that was updated in place"
            .to_string(),
        should_succeed: true,
        expected_error: None,
        expected_status: Some("TDRelaunchAdvised"),
        quote_generator: Box::new(|| {
            let mut tee_tcb_svn2 = [1; 16];
            tee_tcb_svn2[0] = 2;
            generate_tdx_quote_v5(tee_tcb_svn2)
        }),
        collateral_modifier: Some(tdx_collateral_with_module(
            [0x02; 48],
            &[(2, "UpToDate"), (1, "OutOfDate")],
        )),
    });

    samples.push(TestSample {
        name: "tdx_td15_current_revoked".to_string(),
        description: "TD 1.5 quote whose current module ISVSVN is revoked".to_string(),
        should_succeed: false,
        expected_error: Some("TCB status is invalid: Revoked".to_string()),
        expected_status: None,
        quote_generator: Box::new(|| {
            let mut tee_tcb_svn2 = [1; 16];
            tee_tcb_svn2[0] = 2;
            generate_tdx_quote_v5(tee_tcb_svn2)
        }),
        collateral_modifier: Some(tdx_collateral_with_module(
            [0x02; 48],
            &[(2, "Revoked"), (1, "UpToDate")],
        )),
    });

    samples.push(TestSample {
        name: "tdx_debug_enabled".to_string(),
        description: "TDX quote with debug mode enabled".to_string(),
        should_succeed: false,
        expected_error: Some("Debug mode is enabled".to_string()),
        expected_status: None,
        quote_generator: Box::new(|| {
            // Generate TDX quote with debug bit set
            let header = create_sgx_header(4, 2, 0x00000081);
            let mut report = create_tdx_report();
            // Set debug bit (bit 0 of tud field, which is byte 0)
            report.td_attributes[0] |= 0x01; // Debug enabled

            // Rest is same as generate_tdx_quote_v4...
            let pck_cert = fs::read_to_string(format!("{}/pck.pem", CERT_DIR))?;
            let root_cert = fs::read_to_string(format!("{}/root_ca.pem", CERT_DIR))?;
            let pck_chain_for_quote = format!("{}{}", pck_cert, root_cert);

            let pck_key_path = &format!("{}/pck.pkcs8.key", CERT_DIR);
            let pck_key_pair = load_private_key(pck_key_path)?;

            let attestation_key_pair = generate_attestation_key_pair()?;

            let attestation_public_key = attestation_key_pair.public_key().as_ref();
            let mut ecdsa_attestation_key = [0u8; 64];
            ecdsa_attestation_key.copy_from_slice(&attestation_public_key[1..65]);

            let qe_auth_data = vec![0u8; 32];
            let mut qe_hash_data = [0u8; 96];
            qe_hash_data[0..64].copy_from_slice(&ecdsa_attestation_key);
            qe_hash_data[64..].copy_from_slice(&qe_auth_data);
            let qe_hash = ring::digest::digest(&ring::digest::SHA256, &qe_hash_data);

            let mut qe_report_data = create_sgx_report(false);
            qe_report_data.report_data[0..32].copy_from_slice(qe_hash.as_ref());
            let qe_report_bytes = qe_report_data.encode();
            let mut qe_report = [0u8; 384];
            qe_report[..qe_report_bytes.len()].copy_from_slice(&qe_report_bytes);

            let qe_report_signature = sign_data(&pck_key_pair, &qe_report)?;

            let mut signed_data = header.encode();
            signed_data.extend_from_slice(&report.encode());
            let ecdsa_signature = sign_data(&attestation_key_pair, &signed_data)?;

            let qe_report_data = QEReportCertificationData {
                qe_report,
                qe_report_signature,
                qe_auth_data: Data::<u16>::new(qe_auth_data.clone()),
                certification_data: CertificationData {
                    cert_type: 5,
                    body: Data::<u32>::new(pck_chain_for_quote.into_bytes()),
                },
            };

            let auth_data = AuthData::V4(AuthDataV4 {
                ecdsa_signature,
                ecdsa_attestation_key,
                certification_data: CertificationData {
                    cert_type: 5,
                    body: Data::<u32>::new(vec![]),
                },
                qe_report_data,
            });

            let quote = Quote {
                header,
                report: Report::TD10(report),
                auth_data,
            };

            Ok(quote.encode())
        }),
        collateral_modifier: Some(Box::new(|collateral| {
            // Add TDX TCB info with module identity
            if let Some(tcb_str) = collateral["tcb_info"].as_str() {
                if let Ok(mut tcb) = serde_json::from_str::<serde_json::Value>(tcb_str) {
                    tcb["version"] = json!(3);
                    tcb["id"] = json!("TDX");
                    if let Some(tcb_levels) = tcb["tcbLevels"].as_array_mut() {
                        for level in tcb_levels.iter_mut() {
                            if let Some(tcb_obj) = level["tcb"].as_object_mut() {
                                tcb_obj.insert(
                                    "tdxtcbcomponents".to_string(),
                                    make_tcb_components(&[]),
                                );
                            }
                        }
                    }
                    // Provide TDX Module and Module Identities consistent with the
                    // generated TDReport10 so that module identity verification
                    // succeeds and this sample fails only due to debug being set.
                    tcb["tdxModule"] = json!({
                        "mrsigner": hex::encode([0x02u8; 48]),
                        "attributes": hex::encode([0u8; 8]),
                        "attributesMask": hex::encode([0u8; 8]),
                    });
                    tcb["tdxModuleIdentities"] = json!([{
                        "id": "TDX_01",
                        "mrsigner": hex::encode([0x02u8; 48]),
                        "attributes": hex::encode([0u8; 8]),
                        "attributesMask": hex::encode([0u8; 8]),
                        "tcbLevels": [{
                            "tcb": { "isvsvn": 1 },
                            "tcbDate": tcb["issueDate"].clone(),
                            "tcbStatus": "UpToDate",
                            "advisoryIDs": [],
                        }],
                    }]);
                    let new_tcb_info = serde_json::to_string(&tcb)?;
                    let key_path = &format!("{}/tcb_signing.pkcs8.key", CERT_DIR);
                    let key_pair = load_private_key(key_path)?;
                    let tcb_signature = sign_data(&key_pair, new_tcb_info.as_bytes())?;
                    collateral["tcb_info"] = json!(new_tcb_info);
                    collateral["tcb_info_signature"] = json!(hex::encode(tcb_signature));
                }
            }
            update_qe_identity(collateral, "TD_QE", 2)?;
            Ok(())
        })),
    });

    samples.push(TestSample {
        name: "tdx_sept_ve_disabled".to_string(),
        description: "TDX quote without SEPT_VE_DISABLE bit".to_string(),
        should_succeed: false,
        expected_error: Some("SEPT_VE_DISABLE is not enabled".to_string()),
        expected_status: None,
        quote_generator: Box::new(|| {
            let header = create_sgx_header(4, 2, 0x00000081);
            let mut report = create_tdx_report();
            // Clear SEPT_VE_DISABLE bit
            report.td_attributes[3] = 0x00;

            // Generate rest of quote (same as tdx_debug_enabled)
            let pck_cert = fs::read_to_string(format!("{}/pck.pem", CERT_DIR))?;
            let root_cert = fs::read_to_string(format!("{}/root_ca.pem", CERT_DIR))?;
            let pck_chain_for_quote = format!("{}{}", pck_cert, root_cert);
            let pck_key_path = &format!("{}/pck.pkcs8.key", CERT_DIR);
            let pck_key_pair = load_private_key(pck_key_path)?;
            let attestation_key_pair = generate_attestation_key_pair()?;
            let attestation_public_key = attestation_key_pair.public_key().as_ref();
            let mut ecdsa_attestation_key = [0u8; 64];
            ecdsa_attestation_key.copy_from_slice(&attestation_public_key[1..65]);
            let qe_auth_data = vec![0u8; 32];
            let mut qe_hash_data = [0u8; 96];
            qe_hash_data[0..64].copy_from_slice(&ecdsa_attestation_key);
            qe_hash_data[64..].copy_from_slice(&qe_auth_data);
            let qe_hash = ring::digest::digest(&ring::digest::SHA256, &qe_hash_data);
            let mut qe_report_data = create_sgx_report(false);
            qe_report_data.report_data[0..32].copy_from_slice(qe_hash.as_ref());
            let qe_report_bytes = qe_report_data.encode();
            let mut qe_report = [0u8; 384];
            qe_report[..qe_report_bytes.len()].copy_from_slice(&qe_report_bytes);
            let qe_report_signature = sign_data(&pck_key_pair, &qe_report)?;
            let mut signed_data = header.encode();
            signed_data.extend_from_slice(&report.encode());
            let ecdsa_signature = sign_data(&attestation_key_pair, &signed_data)?;
            let qe_report_data = QEReportCertificationData {
                qe_report,
                qe_report_signature,
                qe_auth_data: Data::<u16>::new(qe_auth_data.clone()),
                certification_data: CertificationData {
                    cert_type: 5,
                    body: Data::<u32>::new(pck_chain_for_quote.into_bytes()),
                },
            };
            let auth_data = AuthData::V4(AuthDataV4 {
                ecdsa_signature,
                ecdsa_attestation_key,
                certification_data: CertificationData {
                    cert_type: 5,
                    body: Data::<u32>::new(vec![]),
                },
                qe_report_data,
            });
            let quote = Quote {
                header,
                report: Report::TD10(report),
                auth_data,
            };
            Ok(quote.encode())
        }),
        collateral_modifier: Some(Box::new(|collateral| {
            if let Some(tcb_str) = collateral["tcb_info"].as_str() {
                if let Ok(mut tcb) = serde_json::from_str::<serde_json::Value>(tcb_str) {
                    tcb["version"] = json!(3);
                    tcb["id"] = json!("TDX");
                    if let Some(tcb_levels) = tcb["tcbLevels"].as_array_mut() {
                        for level in tcb_levels.iter_mut() {
                            if let Some(tcb_obj) = level["tcb"].as_object_mut() {
                                tcb_obj.insert(
                                    "tdxtcbcomponents".to_string(),
                                    make_tcb_components(&[]),
                                );
                            }
                        }
                    }
                    tcb["tdxModule"] = json!({
                        "mrsigner": hex::encode([0x02u8; 48]),
                        "attributes": hex::encode([0u8; 8]),
                        "attributesMask": hex::encode([0u8; 8]),
                    });
                    tcb["tdxModuleIdentities"] = json!([{
                        "id": "TDX_01",
                        "mrsigner": hex::encode([0x02u8; 48]),
                        "attributes": hex::encode([0u8; 8]),
                        "attributesMask": hex::encode([0u8; 8]),
                        "tcbLevels": [{
                            "tcb": { "isvsvn": 1 },
                            "tcbDate": tcb["issueDate"].clone(),
                            "tcbStatus": "UpToDate",
                            "advisoryIDs": [],
                        }],
                    }]);
                    let new_tcb_info = serde_json::to_string(&tcb)?;
                    let key_path = &format!("{}/tcb_signing.pkcs8.key", CERT_DIR);
                    let key_pair = load_private_key(key_path)?;
                    let tcb_signature = sign_data(&key_pair, new_tcb_info.as_bytes())?;
                    collateral["tcb_info"] = json!(new_tcb_info);
                    collateral["tcb_info_signature"] = json!(hex::encode(tcb_signature));
                }
            }
            update_qe_identity(collateral, "TD_QE", 2)?;
            Ok(())
        })),
    });

    samples.push(TestSample {
        name: "valid_tdx_v4_tdx15_attributes".to_string(),
        description: "TDX quote with every TDX 1.5 TD attribute accepted by default".to_string(),
        should_succeed: true,
        expected_error: None,
        expected_status: None,
        quote_generator: Box::new(|| {
            generate_tdx_quote_with_td_attributes(&[16, 18, 19, 20, 21, 22, 27, 30, 31, 62])
        }),
        collateral_modifier: Some(tdx_collateral_with_module([0x02; 48], &[(1, "UpToDate")])),
    });

    for (name, bit, error) in [
        ("tdx_profiling_enabled", 5, "TD profiling is enabled"),
        ("tdx_migratable", 29, "TD migration is enabled"),
        ("tdx_servtd_ext_enabled", 17, "SERVTD_EXT is enabled"),
    ] {
        samples.push(TestSample {
            name: name.to_string(),
            description: format!("TDX quote with TD attribute bit {bit} set"),
            should_succeed: false,
            expected_error: Some(error.to_string()),
            expected_status: None,
            quote_generator: Box::new(move || generate_tdx_quote_with_td_attributes(&[bit])),
            collateral_modifier: Some(tdx_collateral_with_module([0x02; 48], &[(1, "UpToDate")])),
        });
    }

    samples.push(TestSample {
        name: "tdx_reserved_bits_set".to_string(),
        description: "TDX quote with reserved bits set in TD attributes".to_string(),
        should_succeed: false,
        expected_error: Some("Reserved bits in TD attributes are set".to_string()),
        expected_status: None,
        quote_generator: Box::new(|| {
            let header = create_sgx_header(4, 2, 0x00000081);
            let mut report = create_tdx_report();
            // Set RESERVED_N bit 23 (byte 2, bit 7).
            report.td_attributes[2] |= 0x80;

            let pck_cert = fs::read_to_string(format!("{}/pck.pem", CERT_DIR))?;
            let root_cert = fs::read_to_string(format!("{}/root_ca.pem", CERT_DIR))?;
            let pck_chain_for_quote = format!("{}{}", pck_cert, root_cert);
            let pck_key_path = &format!("{}/pck.pkcs8.key", CERT_DIR);
            let pck_key_pair = load_private_key(pck_key_path)?;
            let attestation_key_pair = generate_attestation_key_pair()?;
            let attestation_public_key = attestation_key_pair.public_key().as_ref();
            let mut ecdsa_attestation_key = [0u8; 64];
            ecdsa_attestation_key.copy_from_slice(&attestation_public_key[1..65]);
            let qe_auth_data = vec![0u8; 32];
            let mut qe_hash_data = [0u8; 96];
            qe_hash_data[0..64].copy_from_slice(&ecdsa_attestation_key);
            qe_hash_data[64..].copy_from_slice(&qe_auth_data);
            let qe_hash = ring::digest::digest(&ring::digest::SHA256, &qe_hash_data);
            let mut qe_report_data = create_sgx_report(false);
            qe_report_data.report_data[0..32].copy_from_slice(qe_hash.as_ref());
            let qe_report_bytes = qe_report_data.encode();
            let mut qe_report = [0u8; 384];
            qe_report[..qe_report_bytes.len()].copy_from_slice(&qe_report_bytes);
            let qe_report_signature = sign_data(&pck_key_pair, &qe_report)?;
            let mut signed_data = header.encode();
            signed_data.extend_from_slice(&report.encode());
            let ecdsa_signature = sign_data(&attestation_key_pair, &signed_data)?;
            let qe_report_data = QEReportCertificationData {
                qe_report,
                qe_report_signature,
                qe_auth_data: Data::<u16>::new(qe_auth_data.clone()),
                certification_data: CertificationData {
                    cert_type: 5,
                    body: Data::<u32>::new(pck_chain_for_quote.into_bytes()),
                },
            };
            let auth_data = AuthData::V4(AuthDataV4 {
                ecdsa_signature,
                ecdsa_attestation_key,
                certification_data: CertificationData {
                    cert_type: 5,
                    body: Data::<u32>::new(vec![]),
                },
                qe_report_data,
            });
            let quote = Quote {
                header,
                report: Report::TD10(report),
                auth_data,
            };
            Ok(quote.encode())
        }),
        collateral_modifier: Some(Box::new(|collateral| {
            if let Some(tcb_str) = collateral["tcb_info"].as_str() {
                if let Ok(mut tcb) = serde_json::from_str::<serde_json::Value>(tcb_str) {
                    tcb["version"] = json!(3);
                    tcb["id"] = json!("TDX");
                    if let Some(tcb_levels) = tcb["tcbLevels"].as_array_mut() {
                        for level in tcb_levels.iter_mut() {
                            if let Some(tcb_obj) = level["tcb"].as_object_mut() {
                                tcb_obj.insert(
                                    "tdxtcbcomponents".to_string(),
                                    make_tcb_components(&[]),
                                );
                            }
                        }
                    }
                    tcb["tdxModule"] = json!({
                        "mrsigner": hex::encode([0x02u8; 48]),
                        "attributes": hex::encode([0u8; 8]),
                        "attributesMask": hex::encode([0u8; 8]),
                    });
                    tcb["tdxModuleIdentities"] = json!([{
                        "id": "TDX_01",
                        "mrsigner": hex::encode([0x02u8; 48]),
                        "attributes": hex::encode([0u8; 8]),
                        "attributesMask": hex::encode([0u8; 8]),
                        "tcbLevels": [{
                            "tcb": { "isvsvn": 1 },
                            "tcbDate": tcb["issueDate"].clone(),
                            "tcbStatus": "UpToDate",
                            "advisoryIDs": [],
                        }],
                    }]);
                    let new_tcb_info = serde_json::to_string(&tcb)?;
                    let key_path = &format!("{}/tcb_signing.pkcs8.key", CERT_DIR);
                    let key_pair = load_private_key(key_path)?;
                    let tcb_signature = sign_data(&key_pair, new_tcb_info.as_bytes())?;
                    collateral["tcb_info"] = json!(new_tcb_info);
                    collateral["tcb_info_signature"] = json!(hex::encode(tcb_signature));
                }
            }
            update_qe_identity(collateral, "TD_QE", 2)?;
            Ok(())
        })),
    });

    samples.push(TestSample {
        name: "tdx_pks_enabled".to_string(),
        description: "TDX quote with PKS (Protection Keys) enabled".to_string(),
        should_succeed: true,
        expected_error: None,
        expected_status: None,
        quote_generator: Box::new(|| {
            let header = create_sgx_header(4, 2, 0x00000081);
            let mut report = create_tdx_report();
            // Set PKS bit (bit 30, byte 3, bit 6)
            report.td_attributes[3] |= 0x40; // PKS enabled

            let pck_cert = fs::read_to_string(format!("{}/pck.pem", CERT_DIR))?;
            let root_cert = fs::read_to_string(format!("{}/root_ca.pem", CERT_DIR))?;
            let pck_chain_for_quote = format!("{}{}", pck_cert, root_cert);
            let pck_key_path = &format!("{}/pck.pkcs8.key", CERT_DIR);
            let pck_key_pair = load_private_key(pck_key_path)?;
            let attestation_key_pair = generate_attestation_key_pair()?;
            let attestation_public_key = attestation_key_pair.public_key().as_ref();
            let mut ecdsa_attestation_key = [0u8; 64];
            ecdsa_attestation_key.copy_from_slice(&attestation_public_key[1..65]);
            let qe_auth_data = vec![0u8; 32];
            let mut qe_hash_data = [0u8; 96];
            qe_hash_data[0..64].copy_from_slice(&ecdsa_attestation_key);
            qe_hash_data[64..].copy_from_slice(&qe_auth_data);
            let qe_hash = ring::digest::digest(&ring::digest::SHA256, &qe_hash_data);
            let mut qe_report_data = create_sgx_report(false);
            qe_report_data.report_data[0..32].copy_from_slice(qe_hash.as_ref());
            let qe_report_bytes = qe_report_data.encode();
            let mut qe_report = [0u8; 384];
            qe_report[..qe_report_bytes.len()].copy_from_slice(&qe_report_bytes);
            let qe_report_signature = sign_data(&pck_key_pair, &qe_report)?;
            let mut signed_data = header.encode();
            signed_data.extend_from_slice(&report.encode());
            let ecdsa_signature = sign_data(&attestation_key_pair, &signed_data)?;
            let qe_report_data = QEReportCertificationData {
                qe_report,
                qe_report_signature,
                qe_auth_data: Data::<u16>::new(qe_auth_data.clone()),
                certification_data: CertificationData {
                    cert_type: 5,
                    body: Data::<u32>::new(pck_chain_for_quote.into_bytes()),
                },
            };
            let auth_data = AuthData::V4(AuthDataV4 {
                ecdsa_signature,
                ecdsa_attestation_key,
                certification_data: CertificationData {
                    cert_type: 5,
                    body: Data::<u32>::new(vec![]),
                },
                qe_report_data,
            });
            let quote = Quote {
                header,
                report: Report::TD10(report),
                auth_data,
            };
            Ok(quote.encode())
        }),
        collateral_modifier: Some(Box::new(|collateral| {
            if let Some(tcb_str) = collateral["tcb_info"].as_str() {
                if let Ok(mut tcb) = serde_json::from_str::<serde_json::Value>(tcb_str) {
                    tcb["version"] = json!(3);
                    tcb["id"] = json!("TDX");
                    if let Some(tcb_levels) = tcb["tcbLevels"].as_array_mut() {
                        for level in tcb_levels.iter_mut() {
                            if let Some(tcb_obj) = level["tcb"].as_object_mut() {
                                tcb_obj.insert(
                                    "tdxtcbcomponents".to_string(),
                                    make_tcb_components(&[]),
                                );
                            }
                        }
                    }
                    // Module identity should also be present so that this
                    // sample exercises only PKS handling, not module checks.
                    tcb["tdxModule"] = json!({
                        "mrsigner": hex::encode([0x02u8; 48]),
                        "attributes": hex::encode([0u8; 8]),
                        "attributesMask": hex::encode([0u8; 8]),
                    });
                    tcb["tdxModuleIdentities"] = json!([{
                        "id": "TDX_01",
                        "mrsigner": hex::encode([0x02u8; 48]),
                        "attributes": hex::encode([0u8; 8]),
                        "attributesMask": hex::encode([0u8; 8]),
                        "tcbLevels": [{
                            "tcb": { "isvsvn": 1 },
                            "tcbDate": tcb["issueDate"].clone(),
                            "tcbStatus": "UpToDate",
                            "advisoryIDs": [],
                        }],
                    }]);
                    let new_tcb_info = serde_json::to_string(&tcb)?;
                    let key_path = &format!("{}/tcb_signing.pkcs8.key", CERT_DIR);
                    let key_pair = load_private_key(key_path)?;
                    let tcb_signature = sign_data(&key_pair, new_tcb_info.as_bytes())?;
                    collateral["tcb_info"] = json!(new_tcb_info);
                    collateral["tcb_info_signature"] = json!(hex::encode(tcb_signature));
                }
            }
            update_qe_identity(collateral, "TD_QE", 2)?;
            Ok(())
        })),
    });

    samples.push(TestSample {
        name: "tdx_kl_enabled".to_string(),
        description: "TDX quote with KL (Key Locker) enabled".to_string(),
        should_succeed: true,
        expected_error: None,
        expected_status: None,
        quote_generator: Box::new(|| {
            let header = create_sgx_header(4, 2, 0x00000081);
            let mut report = create_tdx_report();
            // Set KL bit (bit 31, byte 3, bit 7)
            report.td_attributes[3] |= 0x80; // KL enabled

            let pck_cert = fs::read_to_string(format!("{}/pck.pem", CERT_DIR))?;
            let root_cert = fs::read_to_string(format!("{}/root_ca.pem", CERT_DIR))?;
            let pck_chain_for_quote = format!("{}{}", pck_cert, root_cert);
            let pck_key_path = &format!("{}/pck.pkcs8.key", CERT_DIR);
            let pck_key_pair = load_private_key(pck_key_path)?;
            let attestation_key_pair = generate_attestation_key_pair()?;
            let attestation_public_key = attestation_key_pair.public_key().as_ref();
            let mut ecdsa_attestation_key = [0u8; 64];
            ecdsa_attestation_key.copy_from_slice(&attestation_public_key[1..65]);
            let qe_auth_data = vec![0u8; 32];
            let mut qe_hash_data = [0u8; 96];
            qe_hash_data[0..64].copy_from_slice(&ecdsa_attestation_key);
            qe_hash_data[64..].copy_from_slice(&qe_auth_data);
            let qe_hash = ring::digest::digest(&ring::digest::SHA256, &qe_hash_data);
            let mut qe_report_data = create_sgx_report(false);
            qe_report_data.report_data[0..32].copy_from_slice(qe_hash.as_ref());
            let qe_report_bytes = qe_report_data.encode();
            let mut qe_report = [0u8; 384];
            qe_report[..qe_report_bytes.len()].copy_from_slice(&qe_report_bytes);
            let qe_report_signature = sign_data(&pck_key_pair, &qe_report)?;
            let mut signed_data = header.encode();
            signed_data.extend_from_slice(&report.encode());
            let ecdsa_signature = sign_data(&attestation_key_pair, &signed_data)?;
            let qe_report_data = QEReportCertificationData {
                qe_report,
                qe_report_signature,
                qe_auth_data: Data::<u16>::new(qe_auth_data.clone()),
                certification_data: CertificationData {
                    cert_type: 5,
                    body: Data::<u32>::new(pck_chain_for_quote.into_bytes()),
                },
            };
            let auth_data = AuthData::V4(AuthDataV4 {
                ecdsa_signature,
                ecdsa_attestation_key,
                certification_data: CertificationData {
                    cert_type: 5,
                    body: Data::<u32>::new(vec![]),
                },
                qe_report_data,
            });
            let quote = Quote {
                header,
                report: Report::TD10(report),
                auth_data,
            };
            Ok(quote.encode())
        }),
        collateral_modifier: Some(Box::new(|collateral| {
            if let Some(tcb_str) = collateral["tcb_info"].as_str() {
                if let Ok(mut tcb) = serde_json::from_str::<serde_json::Value>(tcb_str) {
                    tcb["version"] = json!(3);
                    tcb["id"] = json!("TDX");
                    if let Some(tcb_levels) = tcb["tcbLevels"].as_array_mut() {
                        for level in tcb_levels.iter_mut() {
                            if let Some(tcb_obj) = level["tcb"].as_object_mut() {
                                tcb_obj.insert(
                                    "tdxtcbcomponents".to_string(),
                                    make_tcb_components(&[]),
                                );
                            }
                        }
                    }
                    // Align KL-enabled sample with the same TDX Module
                    // Identity used in the valid TDX sample so that it
                    // exercises only KL handling.
                    tcb["tdxModule"] = json!({
                        "mrsigner": hex::encode([0x02u8; 48]),
                        "attributes": hex::encode([0u8; 8]),
                        "attributesMask": hex::encode([0u8; 8]),
                    });
                    tcb["tdxModuleIdentities"] = json!([{
                        "id": "TDX_01",
                        "mrsigner": hex::encode([0x02u8; 48]),
                        "attributes": hex::encode([0u8; 8]),
                        "attributesMask": hex::encode([0u8; 8]),
                        "tcbLevels": [{
                            "tcb": { "isvsvn": 1 },
                            "tcbDate": tcb["issueDate"].clone(),
                            "tcbStatus": "UpToDate",
                            "advisoryIDs": [],
                        }],
                    }]);
                    let new_tcb_info = serde_json::to_string(&tcb)?;
                    let key_path = &format!("{}/tcb_signing.pkcs8.key", CERT_DIR);
                    let key_pair = load_private_key(key_path)?;
                    let tcb_signature = sign_data(&key_pair, new_tcb_info.as_bytes())?;
                    collateral["tcb_info"] = json!(new_tcb_info);
                    collateral["tcb_info_signature"] = json!(hex::encode(tcb_signature));
                }
            }
            update_qe_identity(collateral, "TD_QE", 2)?;
            Ok(())
        })),
    });

    // Category 2: Debug mode
    println!("\nCategory 2: Debug mode");
    samples.push(TestSample {
        name: "debug_sgx_v3".to_string(),
        description: "SGX v3 in debug mode".to_string(),
        should_succeed: false,
        expected_error: Some("Debug mode is enabled".to_string()),
        expected_status: None,
        quote_generator: Box::new(|| generate_base_quote(3, 2, true)),
        collateral_modifier: None,
    });

    // Category 3: Decode errors
    println!("\nCategory 3: Decode errors");
    samples.push(TestSample {
        name: "invalid_quote_format".to_string(),
        description: "Invalid quote binary format".to_string(),
        should_succeed: false,
        // Invalid binary data causes buffer underflow
        expected_error: Some("Failed to decode quote".to_string()),
        expected_status: None,
        quote_generator: Box::new(generate_invalid_quote),
        collateral_modifier: None,
    });

    samples.push(TestSample {
        name: "truncated_quote".to_string(),
        description: "Truncated quote data".to_string(),
        should_succeed: false,
        // Truncated data causes buffer underflow
        expected_error: Some("Not enough data to fill buffer".to_string()),
        expected_status: None,
        quote_generator: Box::new(generate_truncated_quote),
        collateral_modifier: None,
    });

    // Category 4: Version errors
    // Note: Unsupported versions fail at decode stage with root cause "Unsupported quote version"
    println!("\nCategory 4: Version errors");
    for version in [1, 2, 6, 255] {
        samples.push(TestSample {
            name: format!("unsupported_version_{}", version),
            description: format!("Unsupported quote version {}", version),
            should_succeed: false,
            // Use the root cause error message (from Caused by chain)
            expected_error: Some("Unsupported quote version".to_string()),
            expected_status: None,
            quote_generator: Box::new(move || generate_base_quote(version, 2, false)),
            collateral_modifier: None,
        });
    }

    // Category 5: Key type errors
    println!("\nCategory 5: Key type errors");
    for key_type in [0, 1, 3, 255] {
        samples.push(TestSample {
            name: format!("unsupported_key_type_{}", key_type),
            description: format!("Unsupported key type {}", key_type),
            should_succeed: false,
            expected_error: Some("Unsupported DCAP attestation key type".to_string()),
            expected_status: None,
            quote_generator: Box::new(move || generate_base_quote(3, key_type, false)),
            collateral_modifier: None,
        });
    }

    // Category 6: TCB errors
    println!("\nCategory 6: TCB errors");
    samples.push(TestSample {
        name: "tcb_expired".to_string(),
        description: "Expired TCB info".to_string(),
        should_succeed: false,
        expected_error: Some("TCBInfo expired".to_string()),
        expected_status: None,
        quote_generator: Box::new(|| generate_base_quote(3, 2, false)),
        collateral_modifier: Some(Box::new(|collateral| {
            let tcb_info = json!({
                "id": "SGX",
                "version": 3,
                "issueDate": "2020-01-01T00:00:00Z",
                "nextUpdate": "2020-12-31T23:59:59Z", // Expired
                "fmspc": "00906EA10000",
                "pceId": "0000",
                "tcbType": 0,
                "tcbEvaluationDataNumber": 12,
                "tcbLevels": []
            });
            collateral["tcb_info"] = json!(serde_json::to_string(&tcb_info)?);
            Ok(())
        })),
    });

    samples.push(TestSample {
        name: "tcb_issue_date_future".to_string(),
        description: "TCB info issue date in the future".to_string(),
        should_succeed: false,
        expected_error: Some("TCBInfo issue date is in the future".to_string()),
        expected_status: None,
        quote_generator: Box::new(|| generate_base_quote(3, 2, false)),
        collateral_modifier: Some(Box::new(|collateral| {
            if let Some(tcb_str) = collateral["tcb_info"].as_str() {
                if let Ok(mut tcb) = serde_json::from_str::<serde_json::Value>(tcb_str) {
                    tcb["issueDate"] = json!("2999-01-01T00:00:00Z");
                    tcb["nextUpdate"] = json!("2999-12-31T23:59:59Z");
                    let new_tcb_info = serde_json::to_string(&tcb)?;
                    let key_path = &format!("{}/tcb_signing.pkcs8.key", CERT_DIR);
                    let key_pair = load_private_key(key_path)?;
                    let tcb_signature = sign_data(&key_pair, new_tcb_info.as_bytes())?;
                    collateral["tcb_info"] = json!(new_tcb_info);
                    collateral["tcb_info_signature"] = json!(hex::encode(tcb_signature));
                }
            }
            Ok(())
        })),
    });

    samples.push(TestSample {
        name: "sgx_tcb_id_mismatch".to_string(),
        description: "SGX quote with non-SGX TCB info".to_string(),
        should_succeed: false,
        expected_error: Some("SGX quote with non-SGX TCB info in the collateral".to_string()),
        expected_status: None,
        quote_generator: Box::new(|| generate_base_quote(3, 2, false)),
        collateral_modifier: Some(Box::new(|collateral| {
            if let Some(tcb_str) = collateral["tcb_info"].as_str() {
                if let Ok(mut tcb) = serde_json::from_str::<serde_json::Value>(tcb_str) {
                    tcb["id"] = json!("TDX");
                    tcb["version"] = json!(3);
                    let new_tcb_info = serde_json::to_string(&tcb)?;
                    let key_path = &format!("{}/tcb_signing.pkcs8.key", CERT_DIR);
                    let key_pair = load_private_key(key_path)?;
                    let tcb_signature = sign_data(&key_pair, new_tcb_info.as_bytes())?;
                    collateral["tcb_info"] = json!(new_tcb_info);
                    collateral["tcb_info_signature"] = json!(hex::encode(tcb_signature));
                }
            }
            Ok(())
        })),
    });

    samples.push(TestSample {
        name: "invalid_tcb_json".to_string(),
        description: "Invalid TCB JSON format".to_string(),
        should_succeed: false,
        expected_error: Some("Failed to decode TcbInfo".to_string()),
        expected_status: None,
        quote_generator: Box::new(|| generate_base_quote(3, 2, false)),
        collateral_modifier: Some(Box::new(|collateral| {
            collateral["tcb_info"] = json!("INVALID JSON");
            Ok(())
        })),
    });

    // Component-wise SVN comparison test cases
    samples.push(TestSample {
        name: "sgx_component_svn_mismatch".to_string(),
        description: "SGX quote with component SVN mismatch (1,3,2 vs required 1,2,3)".to_string(),
        should_succeed: false,
        expected_error: Some("No matching TCB level found".to_string()),
        expected_status: None,
        quote_generator: Box::new(|| generate_base_quote(3, 2, false)),
        collateral_modifier: Some(Box::new(|collateral| {
            // Set TCB info to require higher SVN values than the quote provides
            if let Some(tcb_str) = collateral["tcb_info"].as_str() {
                if let Ok(mut tcb) = serde_json::from_str::<serde_json::Value>(tcb_str) {
                    if let Some(levels) = tcb["tcbLevels"].as_array_mut() {
                        for level in levels {
                            if let Some(tcb_obj) = level["tcb"].as_object_mut() {
                                // Set SGX components to require [1, 2, 3, 0...]
                                tcb_obj.insert(
                                    "sgxtcbcomponents".to_string(),
                                    make_tcb_components(&[1, 2, 3]),
                                );
                            }
                        }
                    }
                    let new_tcb_info = serde_json::to_string(&tcb)?;

                    let key_path = &format!("{}/tcb_signing.pkcs8.key", CERT_DIR);
                    let key_pair = load_private_key(key_path)?;
                    let tcb_signature = sign_data(&key_pair, new_tcb_info.as_bytes())?;

                    collateral["tcb_info"] = json!(new_tcb_info);
                    collateral["tcb_info_signature"] = json!(hex::encode(tcb_signature));
                }
            }
            Ok(())
        })),
    });

    samples.push(TestSample {
        name: "tdx_component_svn_mismatch".to_string(),
        description: "TDX quote with component SVN mismatch (1,3,2 vs required 1,2,3)".to_string(),
        should_succeed: false,
        expected_error: Some("No matching TCB level found".to_string()),
        expected_status: None,
        quote_generator: Box::new(generate_tdx_quote_v4),
        collateral_modifier: Some(Box::new(|collateral| {
            // Set TCB info to require higher TDX component SVN values
            if let Some(tcb_str) = collateral["tcb_info"].as_str() {
                if let Ok(mut tcb) = serde_json::from_str::<serde_json::Value>(tcb_str) {
                    // Set TCB info id to TDX for TDX quote
                    tcb["id"] = json!("TDX");
                    tcb["version"] = json!(3);
                    if let Some(levels) = tcb["tcbLevels"].as_array_mut() {
                        for level in levels {
                            if let Some(tcb_obj) = level["tcb"].as_object_mut() {
                                // Set TDX components to require [1, 2, 3, 0...] but quote will have [0, 0, 0...]
                                tcb_obj.insert(
                                    "tdxtcbcomponents".to_string(),
                                    make_tcb_components(&[1, 2, 3]),
                                );
                            }
                        }
                    }
                    let new_tcb_info = serde_json::to_string(&tcb)?;

                    let key_path = &format!("{}/tcb_signing.pkcs8.key", CERT_DIR);
                    let key_pair = load_private_key(key_path)?;
                    let tcb_signature = sign_data(&key_pair, new_tcb_info.as_bytes())?;

                    collateral["tcb_info"] = json!(new_tcb_info);
                    collateral["tcb_info_signature"] = json!(hex::encode(tcb_signature));
                }
            }
            // Update QE Identity to TD_QE for TDX quote
            update_qe_identity(collateral, "TD_QE", 2)?;
            Ok(())
        })),
    });

    samples.push(TestSample {
        name: "component_svn_all_higher".to_string(),
        description: "Quote with all component SVN values higher than required (all zeros pass when required is all zeros)".to_string(),
        should_succeed: true,
        expected_error: None,
        expected_status: None,
        quote_generator: Box::new(|| generate_base_quote(3, 2, false)),
        collateral_modifier: Some(Box::new(|collateral| {
            // Set TCB info to require all zeros - quote has all zeros so should pass
            if let Some(tcb_str) = collateral["tcb_info"].as_str() {
                if let Ok(mut tcb) = serde_json::from_str::<serde_json::Value>(tcb_str) {
                    if let Some(levels) = tcb["tcbLevels"].as_array_mut() {
                        for level in levels {
                            if let Some(tcb_obj) = level["tcb"].as_object_mut() {
                                // Set SGX components to require all zeros - quote has all zeros so should pass
                                tcb_obj.insert("sgxtcbcomponents".to_string(), make_tcb_components(&[]));
                            }
                        }
                    }
                    let new_tcb_info = serde_json::to_string(&tcb)?;

                    let key_path = &format!("{}/tcb_signing.pkcs8.key", CERT_DIR);
                    let key_pair = load_private_key(key_path)?;
                    let tcb_signature = sign_data(&key_pair, new_tcb_info.as_bytes())?;

                    collateral["tcb_info"] = json!(new_tcb_info);
                    collateral["tcb_info_signature"] = json!(hex::encode(tcb_signature));
                }
            }
            Ok(())
        })),
    });

    // Category 7: Certificate chain errors
    println!("\nCategory 7: Certificate chain errors");
    samples.push(TestSample {
        name: "short_tcb_chain".to_string(),
        description: "TCB certificate chain too short".to_string(),
        should_succeed: false,
        expected_error: Some("Certificate chain is too short for TCB Info".to_string()),
        expected_status: None,
        quote_generator: Box::new(|| generate_base_quote(3, 2, false)),
        collateral_modifier: Some(Box::new(|collateral| {
            collateral["tcb_info_issuer_chain"] = json!("\n");
            Ok(())
        })),
    });

    samples.push(TestSample {
        name: "invalid_cert_format".to_string(),
        description: "Invalid certificate format in TCB chain".to_string(),
        should_succeed: false,
        expected_error: Some("Certificate chain is too short for TCB Info".to_string()),
        expected_status: None,
        quote_generator: Box::new(|| generate_base_quote(3, 2, false)),
        collateral_modifier: Some(Box::new(|collateral| {
            // Use malformed certificate data (missing proper PEM headers/footers)
            let invalid_cert = "INVALID_CERTIFICATE_DATA_NOT_PROPERLY_FORMATTED";
            collateral["tcb_info_issuer_chain"] = json!(invalid_cert);
            Ok(())
        })),
    });

    // Category 8: Signature errors
    println!("\nCategory 8: Signature errors");
    samples.push(TestSample {
        name: "invalid_tcb_signature".to_string(),
        description: "Invalid TCB info signature".to_string(),
        should_succeed: false,
        expected_error: Some("Signature is invalid for tcb_info".to_string()),
        expected_status: None,
        quote_generator: Box::new(|| generate_base_quote(3, 2, false)),
        collateral_modifier: Some(Box::new(|collateral| {
            collateral["tcb_info_signature"] = json!("00".repeat(64));
            Ok(())
        })),
    });

    // Category 9: FMSPC errors
    println!("\nCategory 9: FMSPC errors");
    samples.push(TestSample {
        name: "fmspc_mismatch".to_string(),
        description: "FMSPC mismatch between quote and TCB".to_string(),
        should_succeed: false,
        expected_error: Some("Fmspc mismatch".to_string()),
        expected_status: None,
        quote_generator: Box::new(|| generate_base_quote(3, 2, false)),
        collateral_modifier: Some(Box::new(|collateral| {
            if let Some(tcb_str) = collateral["tcb_info"].as_str() {
                if let Ok(mut tcb) = serde_json::from_str::<serde_json::Value>(tcb_str) {
                    tcb["fmspc"] = json!("FFFFFFFFFFFF");
                    let new_tcb_info = serde_json::to_string(&tcb)?;

                    // Re-sign the modified TCB info
                    let key_path = &format!("{}/tcb_signing.pkcs8.key", CERT_DIR);
                    let key_pair = load_private_key(key_path)?;
                    let tcb_signature = sign_data(&key_pair, new_tcb_info.as_bytes())?;

                    collateral["tcb_info"] = json!(new_tcb_info);
                    collateral["tcb_info_signature"] = json!(hex::encode(tcb_signature));
                }
            }
            Ok(())
        })),
    });

    // Category 10: QE report errors
    println!("\nCategory 10: QE report errors");
    samples.push(TestSample {
        name: "qe_report_hash_mismatch".to_string(),
        description: "QE report hash mismatch".to_string(),
        should_succeed: false,
        expected_error: Some("QE report hash mismatch".to_string()),
        expected_status: None,
        quote_generator: Box::new(|| {
            // Generate quote with wrong QE report hash
            let header = create_sgx_header(3, 2, 0);
            let report = create_sgx_report(false);

            let pck_cert = fs::read_to_string(format!("{}/pck.pem", CERT_DIR))?;
            let root_cert = fs::read_to_string(format!("{}/root_ca.pem", CERT_DIR))?;
            let pck_chain_for_quote = format!("{}{}", pck_cert, root_cert);

            let pck_key_path = &format!("{}/pck.pkcs8.key", CERT_DIR);
            let pck_key_pair = load_private_key(pck_key_path)?;

            let attestation_key_pair = generate_attestation_key_pair()?;
            let attestation_public_key = attestation_key_pair.public_key().as_ref();
            let mut ecdsa_attestation_key = [0u8; 64];
            ecdsa_attestation_key.copy_from_slice(&attestation_public_key[1..65]);

            let qe_auth_data = vec![0u8; 32];

            // Create QE report with WRONG hash (use zeros instead of correct hash)
            let qe_report_data = create_sgx_report(false);
            // Don't set the correct hash - leave it as zeros
            let qe_report_bytes = qe_report_data.encode();
            let mut qe_report = [0u8; 384];
            qe_report[..qe_report_bytes.len()].copy_from_slice(&qe_report_bytes);

            let qe_report_signature = sign_data(&pck_key_pair, &qe_report)?;

            let certification_data = CertificationData {
                cert_type: 5,
                body: Data::<u32>::new(pck_chain_for_quote.into_bytes()),
            };

            let mut signed_data = header.encode();
            signed_data.extend_from_slice(&report.encode());
            let ecdsa_signature = sign_data(&attestation_key_pair, &signed_data)?;

            let auth_data = AuthData::V3(AuthDataV3 {
                ecdsa_signature,
                ecdsa_attestation_key,
                qe_report,
                qe_report_signature,
                qe_auth_data: Data::<u16>::new(qe_auth_data),
                certification_data,
            });

            let quote = Quote {
                header,
                report: Report::SgxEnclave(report),
                auth_data,
            };

            Ok(quote.encode())
        }),
        collateral_modifier: None,
    });

    samples.push(TestSample {
        name: "invalid_qe_report_signature".to_string(),
        description: "Invalid QE report signature".to_string(),
        should_succeed: false,
        expected_error: Some("Signature is invalid for qe_report in quote".to_string()),
        expected_status: None,
        quote_generator: Box::new(|| {
            // Generate quote with invalid QE report signature (all zeros)
            let header = create_sgx_header(3, 2, 0);
            let report = create_sgx_report(false);

            let pck_cert = fs::read_to_string(format!("{}/pck.pem", CERT_DIR))?;
            let root_cert = fs::read_to_string(format!("{}/root_ca.pem", CERT_DIR))?;
            let pck_chain_for_quote = format!("{}{}", pck_cert, root_cert);

            let attestation_key_pair = generate_attestation_key_pair()?;
            let attestation_public_key = attestation_key_pair.public_key().as_ref();
            let mut ecdsa_attestation_key = [0u8; 64];
            ecdsa_attestation_key.copy_from_slice(&attestation_public_key[1..65]);

            let qe_auth_data = vec![0u8; 32];

            let mut qe_hash_data = [0u8; 96];
            qe_hash_data[0..64].copy_from_slice(&ecdsa_attestation_key);
            qe_hash_data[64..].copy_from_slice(&qe_auth_data);
            let qe_hash = ring::digest::digest(&ring::digest::SHA256, &qe_hash_data);

            let mut qe_report_data = create_sgx_report(false);
            qe_report_data.report_data[0..32].copy_from_slice(qe_hash.as_ref());
            let qe_report_bytes = qe_report_data.encode();
            let mut qe_report = [0u8; 384];
            qe_report[..qe_report_bytes.len()].copy_from_slice(&qe_report_bytes);

            // Use INVALID signature (all zeros)
            let qe_report_signature = [0u8; 64];

            let certification_data = CertificationData {
                cert_type: 5,
                body: Data::<u32>::new(pck_chain_for_quote.into_bytes()),
            };

            let mut signed_data = header.encode();
            signed_data.extend_from_slice(&report.encode());
            let ecdsa_signature = sign_data(&attestation_key_pair, &signed_data)?;

            let auth_data = AuthData::V3(AuthDataV3 {
                ecdsa_signature,
                ecdsa_attestation_key,
                qe_report,
                qe_report_signature,
                qe_auth_data: Data::<u16>::new(qe_auth_data),
                certification_data,
            });

            let quote = Quote {
                header,
                report: Report::SgxEnclave(report),
                auth_data,
            };

            Ok(quote.encode())
        }),
        collateral_modifier: None,
    });

    samples.push(TestSample {
        name: "invalid_quote_signature".to_string(),
        description: "Invalid ISV enclave report signature".to_string(),
        should_succeed: false,
        expected_error: Some("ISV enclave report signature is invalid".to_string()),
        expected_status: None,
        quote_generator: Box::new(|| {
            // Generate quote with invalid quote signature (all zeros)
            let header = create_sgx_header(3, 2, 0);
            let report = create_sgx_report(false);

            let pck_cert = fs::read_to_string(format!("{}/pck.pem", CERT_DIR))?;
            let root_cert = fs::read_to_string(format!("{}/root_ca.pem", CERT_DIR))?;
            let pck_chain_for_quote = format!("{}{}", pck_cert, root_cert);

            let pck_key_path = &format!("{}/pck.pkcs8.key", CERT_DIR);
            let pck_key_pair = load_private_key(pck_key_path)?;

            let attestation_key_pair = generate_attestation_key_pair()?;
            let attestation_public_key = attestation_key_pair.public_key().as_ref();
            let mut ecdsa_attestation_key = [0u8; 64];
            ecdsa_attestation_key.copy_from_slice(&attestation_public_key[1..65]);

            let qe_auth_data = vec![0u8; 32];

            let mut qe_hash_data = [0u8; 96];
            qe_hash_data[0..64].copy_from_slice(&ecdsa_attestation_key);
            qe_hash_data[64..].copy_from_slice(&qe_auth_data);
            let qe_hash = ring::digest::digest(&ring::digest::SHA256, &qe_hash_data);

            let mut qe_report_data = create_sgx_report(false);
            qe_report_data.report_data[0..32].copy_from_slice(qe_hash.as_ref());
            let qe_report_bytes = qe_report_data.encode();
            let mut qe_report = [0u8; 384];
            qe_report[..qe_report_bytes.len()].copy_from_slice(&qe_report_bytes);

            let qe_report_signature = sign_data(&pck_key_pair, &qe_report)?;

            let ecdsa_signature = fake_signature_rs_eq_1();

            let certification_data = CertificationData {
                cert_type: 5,
                body: Data::<u32>::new(pck_chain_for_quote.into_bytes()),
            };

            let auth_data = AuthData::V3(AuthDataV3 {
                ecdsa_signature,
                ecdsa_attestation_key,
                qe_report,
                qe_report_signature,
                qe_auth_data: Data::<u16>::new(qe_auth_data),
                certification_data,
            });

            let quote = Quote {
                header,
                report: Report::SgxEnclave(report),
                auth_data,
            };

            Ok(quote.encode())
        }),
        collateral_modifier: None,
    });

    // Category 11: QE Identity errors
    println!("\nCategory 11: QE Identity errors");

    samples.push(TestSample {
        name: "qe_identity_expired".to_string(),
        description: "Expired QE Identity".to_string(),
        should_succeed: false,
        expected_error: Some("QE Identity expired".to_string()),
        expected_status: None,
        quote_generator: Box::new(|| generate_base_quote(3, 2, false)),
        collateral_modifier: Some(Box::new(|collateral| {
            // Create QE Identity with expired nextUpdate
            let qe_identity = json!({
                "id": "QE",
                "version": 2,
                "issueDate": "2020-01-01T00:00:00Z",
                "nextUpdate": "2020-01-02T00:00:00Z",  // Far in the past
                "tcbEvaluationDataNumber": 17,
                "miscselect": "00000000",
                "miscselectMask": "FFFFFFFF",
                "attributes": "00000000000000000000000000000000",
                "attributesMask": "00000000000000000000000000000000",
                "mrsigner": "0000000000000000000000000000000000000000000000000000000000000000",
                "isvprodid": 0,
                "tcbLevels": [{
                    "tcb": { "isvsvn": 0 },
                    "tcbDate": "2020-01-01T00:00:00Z",
                    "tcbStatus": "UpToDate",
                    "advisoryIDs": []
                }]
            });
            let qe_identity_json = serde_json::to_string(&qe_identity)?;

            // Sign with valid key
            let key_path = &format!("{}/tcb_signing.pkcs8.key", CERT_DIR);
            let key_pair = load_private_key(key_path)?;
            let qe_identity_signature = sign_data(&key_pair, qe_identity_json.as_bytes())?;

            collateral["qe_identity"] = json!(qe_identity_json);
            collateral["qe_identity_signature"] = json!(hex::encode(qe_identity_signature));
            Ok(())
        })),
    });

    samples.push(TestSample {
        name: "qe_identity_issue_date_future".to_string(),
        description: "QE Identity issue date in the future".to_string(),
        should_succeed: false,
        expected_error: Some("QE Identity issue date is in the future".to_string()),
        expected_status: None,
        quote_generator: Box::new(|| generate_base_quote(3, 2, false)),
        collateral_modifier: Some(Box::new(|collateral| {
            let qe_identity = json!({
                "id": "QE",
                "version": 2,
                "issueDate": "2999-01-01T00:00:00Z",
                "nextUpdate": "2999-12-31T23:59:59Z",
                "tcbEvaluationDataNumber": 17,
                "miscselect": "00000000",
                "miscselectMask": "FFFFFFFF",
                "attributes": "00000000000000000000000000000000",
                "attributesMask": "00000000000000000000000000000000",
                "mrsigner": "0000000000000000000000000000000000000000000000000000000000000000",
                "isvprodid": 0,
                "tcbLevels": [{
                    "tcb": { "isvsvn": 0 },
                    "tcbDate": "2024-01-01T00:00:00Z",
                    "tcbStatus": "UpToDate",
                    "advisoryIDs": []
                }]
            });
            let qe_identity_json = serde_json::to_string(&qe_identity)?;

            let key_path = &format!("{}/tcb_signing.pkcs8.key", CERT_DIR);
            let key_pair = load_private_key(key_path)?;
            let qe_identity_signature = sign_data(&key_pair, qe_identity_json.as_bytes())?;

            collateral["qe_identity"] = json!(qe_identity_json);
            collateral["qe_identity_signature"] = json!(hex::encode(qe_identity_signature));
            Ok(())
        })),
    });

    samples.push(TestSample {
        name: "invalid_qe_identity_json".to_string(),
        description: "Invalid QE Identity JSON format".to_string(),
        should_succeed: false,
        expected_error: Some("Failed to decode QeIdentity".to_string()),
        expected_status: None,
        quote_generator: Box::new(|| generate_base_quote(3, 2, false)),
        collateral_modifier: Some(Box::new(|collateral| {
            collateral["qe_identity"] = json!("not valid json {{{");
            Ok(())
        })),
    });

    samples.push(TestSample {
        name: "short_qe_identity_chain".to_string(),
        description: "QE Identity certificate chain too short".to_string(),
        should_succeed: false,
        expected_error: Some("Certificate chain is too short for QE Identity".to_string()),
        expected_status: None,
        quote_generator: Box::new(|| generate_base_quote(3, 2, false)),
        collateral_modifier: Some(Box::new(|collateral| {
            collateral["qe_identity_issuer_chain"] = json!("\n");
            Ok(())
        })),
    });

    samples.push(TestSample {
        name: "invalid_qe_identity_signature".to_string(),
        description: "Invalid QE Identity signature".to_string(),
        should_succeed: false,
        expected_error: Some("Signature is invalid for qe_identity".to_string()),
        expected_status: None,
        quote_generator: Box::new(|| generate_base_quote(3, 2, false)),
        collateral_modifier: Some(Box::new(|collateral| {
            collateral["qe_identity_signature"] = json!("00".repeat(64));
            Ok(())
        })),
    });

    samples.push(TestSample {
        name: "qe_mrsigner_mismatch".to_string(),
        description: "QE MRSIGNER mismatch".to_string(),
        should_succeed: false,
        expected_error: Some("QE MRSIGNER mismatch".to_string()),
        expected_status: None,
        quote_generator: Box::new(|| generate_base_quote(3, 2, false)),
        collateral_modifier: Some(Box::new(|collateral| {
            // Create QE Identity with different MRSIGNER
            let qe_identity = json!({
                "id": "QE",
                "version": 2,
                "issueDate": "2024-01-01T00:00:00Z",
                "nextUpdate": "2099-12-31T23:59:59Z",
                "tcbEvaluationDataNumber": 17,
                "miscselect": "00000000",
                "miscselectMask": "FFFFFFFF",
                "attributes": "00000000000000000000000000000000",
                "attributesMask": "00000000000000000000000000000000",
                "mrsigner": "FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF",  // Wrong MRSIGNER
                "isvprodid": 0,
                "tcbLevels": [{
                    "tcb": { "isvsvn": 0 },
                    "tcbDate": "2024-01-01T00:00:00Z",
                    "tcbStatus": "UpToDate",
                    "advisoryIDs": []
                }]
            });
            let qe_identity_json = serde_json::to_string(&qe_identity)?;

            let key_path = &format!("{}/tcb_signing.pkcs8.key", CERT_DIR);
            let key_pair = load_private_key(key_path)?;
            let qe_identity_signature = sign_data(&key_pair, qe_identity_json.as_bytes())?;

            collateral["qe_identity"] = json!(qe_identity_json);
            collateral["qe_identity_signature"] = json!(hex::encode(qe_identity_signature));
            Ok(())
        })),
    });

    samples.push(TestSample {
        name: "qe_isvprodid_mismatch".to_string(),
        description: "QE ISVPRODID mismatch".to_string(),
        should_succeed: false,
        expected_error: Some("QE ISVPRODID mismatch".to_string()),
        expected_status: None,
        quote_generator: Box::new(|| generate_base_quote(3, 2, false)),
        collateral_modifier: Some(Box::new(|collateral| {
            // Create QE Identity with different ISVPRODID
            let qe_identity = json!({
                "id": "QE",
                "version": 2,
                "issueDate": "2024-01-01T00:00:00Z",
                "nextUpdate": "2099-12-31T23:59:59Z",
                "tcbEvaluationDataNumber": 17,
                "miscselect": "00000000",
                "miscselectMask": "FFFFFFFF",
                "attributes": "00000000000000000000000000000000",
                "attributesMask": "00000000000000000000000000000000",
                "mrsigner": "0000000000000000000000000000000000000000000000000000000000000000",
                "isvprodid": 999,  // Wrong ISVPRODID
                "tcbLevels": [{
                    "tcb": { "isvsvn": 0 },
                    "tcbDate": "2024-01-01T00:00:00Z",
                    "tcbStatus": "UpToDate",
                    "advisoryIDs": []
                }]
            });
            let qe_identity_json = serde_json::to_string(&qe_identity)?;

            let key_path = &format!("{}/tcb_signing.pkcs8.key", CERT_DIR);
            let key_pair = load_private_key(key_path)?;
            let qe_identity_signature = sign_data(&key_pair, qe_identity_json.as_bytes())?;

            collateral["qe_identity"] = json!(qe_identity_json);
            collateral["qe_identity_signature"] = json!(hex::encode(qe_identity_signature));
            Ok(())
        })),
    });

    samples.push(TestSample {
        name: "qe_miscselect_mismatch".to_string(),
        description: "QE MISCSELECT mismatch".to_string(),
        should_succeed: false,
        expected_error: Some("QE MISCSELECT mismatch".to_string()),
        expected_status: None,
        quote_generator: Box::new(|| generate_base_quote(3, 2, false)),
        collateral_modifier: Some(Box::new(|collateral| {
            // Create QE Identity with different MISCSELECT (with full mask, so it must match exactly)
            let qe_identity = json!({
                "id": "QE",
                "version": 2,
                "issueDate": "2024-01-01T00:00:00Z",
                "nextUpdate": "2099-12-31T23:59:59Z",
                "tcbEvaluationDataNumber": 17,
                "miscselect": "FFFFFFFF",  // Wrong MISCSELECT
                "miscselectMask": "FFFFFFFF",  // Full mask
                "attributes": "00000000000000000000000000000000",
                "attributesMask": "00000000000000000000000000000000",
                "mrsigner": "0000000000000000000000000000000000000000000000000000000000000000",
                "isvprodid": 0,
                "tcbLevels": [{
                    "tcb": { "isvsvn": 0 },
                    "tcbDate": "2024-01-01T00:00:00Z",
                    "tcbStatus": "UpToDate",
                    "advisoryIDs": []
                }]
            });
            let qe_identity_json = serde_json::to_string(&qe_identity)?;

            let key_path = &format!("{}/tcb_signing.pkcs8.key", CERT_DIR);
            let key_pair = load_private_key(key_path)?;
            let qe_identity_signature = sign_data(&key_pair, qe_identity_json.as_bytes())?;

            collateral["qe_identity"] = json!(qe_identity_json);
            collateral["qe_identity_signature"] = json!(hex::encode(qe_identity_signature));
            Ok(())
        })),
    });

    samples.push(TestSample {
        name: "qe_attributes_mismatch".to_string(),
        description: "QE ATTRIBUTES mismatch".to_string(),
        should_succeed: false,
        expected_error: Some("QE ATTRIBUTES mismatch".to_string()),
        expected_status: None,
        quote_generator: Box::new(|| generate_base_quote(3, 2, false)),
        collateral_modifier: Some(Box::new(|collateral| {
            // Create QE Identity with different ATTRIBUTES (with full mask, so it must match exactly)
            let qe_identity = json!({
                "id": "QE",
                "version": 2,
                "issueDate": "2024-01-01T00:00:00Z",
                "nextUpdate": "2099-12-31T23:59:59Z",
                "tcbEvaluationDataNumber": 17,
                "miscselect": "00000000",
                "miscselectMask": "FFFFFFFF",
                "attributes": "FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF",  // Wrong ATTRIBUTES
                "attributesMask": "FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF",  // Full mask
                "mrsigner": "0000000000000000000000000000000000000000000000000000000000000000",
                "isvprodid": 0,
                "tcbLevels": [{
                    "tcb": { "isvsvn": 0 },
                    "tcbDate": "2024-01-01T00:00:00Z",
                    "tcbStatus": "UpToDate",
                    "advisoryIDs": []
                }]
            });
            let qe_identity_json = serde_json::to_string(&qe_identity)?;

            let key_path = &format!("{}/tcb_signing.pkcs8.key", CERT_DIR);
            let key_pair = load_private_key(key_path)?;
            let qe_identity_signature = sign_data(&key_pair, qe_identity_json.as_bytes())?;

            collateral["qe_identity"] = json!(qe_identity_json);
            collateral["qe_identity_signature"] = json!(hex::encode(qe_identity_signature));
            Ok(())
        })),
    });

    samples.push(TestSample {
        name: "qe_debug_enabled".to_string(),
        description: "Quote with debug flag set in QE report should be rejected".to_string(),
        should_succeed: false,
        expected_error: Some("Debug mode is enabled".to_string()),
        expected_status: None,
        quote_generator: Box::new(generate_quote_with_debug_qe),
        collateral_modifier: Some(Box::new(|collateral| {
            // Create QE Identity that requires debug bit to be 0 (production mode)
            // Using mask 0x02 on byte 0 to check the debug bit
            let qe_identity = json!({
                "id": "QE",
                "version": 2,
                "issueDate": "2024-01-01T00:00:00Z",
                "nextUpdate": "2099-12-31T23:59:59Z",
                "tcbEvaluationDataNumber": 17,
                "miscselect": "00000000",
                "miscselectMask": "FFFFFFFF",
                "attributes": "00000000000000000000000000000000",  // Expects debug bit = 0
                "attributesMask": "02000000000000000000000000000000",  // Mask checks only debug bit
                "mrsigner": "0000000000000000000000000000000000000000000000000000000000000000",
                "isvprodid": 0,
                "tcbLevels": [{
                    "tcb": { "isvsvn": 0 },
                    "tcbDate": "2024-01-01T00:00:00Z",
                    "tcbStatus": "UpToDate",
                    "advisoryIDs": []
                }]
            });
            let qe_identity_json = serde_json::to_string(&qe_identity)?;

            let key_path = &format!("{}/tcb_signing.pkcs8.key", CERT_DIR);
            let key_pair = load_private_key(key_path)?;
            let qe_identity_signature = sign_data(&key_pair, qe_identity_json.as_bytes())?;

            collateral["qe_identity"] = json!(qe_identity_json);
            collateral["qe_identity_signature"] = json!(hex::encode(qe_identity_signature));
            Ok(())
        })),
    });

    // Category 12: Unknown TCB status
    println!("\nCategory 12: Unknown TCB status");

    samples.push(TestSample {
        name: "unknown_tcb_status".to_string(),
        description: "Quote with no matching TCB level (empty tcbLevels array)".to_string(),
        should_succeed: false,
        expected_error: Some("No matching TCB level found".to_string()),
        expected_status: None,
        quote_generator: Box::new(|| generate_base_quote(3, 2, false)),
        collateral_modifier: Some(Box::new(|collateral| {
            // Use empty tcbLevels array - no matching level will be found
            if let Some(tcb_str) = collateral["tcb_info"].as_str() {
                if let Ok(mut tcb) = serde_json::from_str::<serde_json::Value>(tcb_str) {
                    tcb["tcbLevels"] = json!([]); // Empty array
                    let new_tcb_info = serde_json::to_string(&tcb)?;

                    let key_path = &format!("{}/tcb_signing.pkcs8.key", CERT_DIR);
                    let key_pair = load_private_key(key_path)?;
                    let tcb_signature = sign_data(&key_pair, new_tcb_info.as_bytes())?;

                    collateral["tcb_info"] = json!(new_tcb_info);
                    collateral["tcb_info_signature"] = json!(hex::encode(tcb_signature));
                }
            }
            Ok(())
        })),
    });

    samples.push(TestSample {
        name: "revoked_platform_tcb".to_string(),
        description: "Quote with Revoked platform TCB status".to_string(),
        should_succeed: false,
        expected_error: Some("TCB status is invalid: Revoked".to_string()),
        expected_status: None,
        quote_generator: Box::new(|| generate_base_quote(3, 2, false)),
        collateral_modifier: Some(Box::new(|collateral| {
            // Set platform TCB status to Revoked
            if let Some(tcb_str) = collateral["tcb_info"].as_str() {
                if let Ok(mut tcb) = serde_json::from_str::<serde_json::Value>(tcb_str) {
                    if let Some(levels) = tcb["tcbLevels"].as_array_mut() {
                        for level in levels {
                            level["tcbStatus"] = json!("Revoked");
                        }
                    }
                    let new_tcb_info = serde_json::to_string(&tcb)?;

                    let key_path = &format!("{}/tcb_signing.pkcs8.key", CERT_DIR);
                    let key_pair = load_private_key(key_path)?;
                    let tcb_signature = sign_data(&key_pair, new_tcb_info.as_bytes())?;

                    collateral["tcb_info"] = json!(new_tcb_info);
                    collateral["tcb_info_signature"] = json!(hex::encode(tcb_signature));
                }
            }
            Ok(())
        })),
    });

    samples.push(TestSample {
        name: "revoked_qe_tcb".to_string(),
        description: "Quote with Revoked QE TCB status".to_string(),
        should_succeed: false,
        expected_error: Some("TCB status is invalid: Revoked".to_string()),
        expected_status: None,
        quote_generator: Box::new(|| generate_base_quote(3, 2, false)),
        collateral_modifier: Some(Box::new(|collateral| {
            // Set QE TCB status to Revoked
            if let Some(qe_str) = collateral["qe_identity"].as_str() {
                if let Ok(mut qe_identity) = serde_json::from_str::<serde_json::Value>(qe_str) {
                    if let Some(levels) = qe_identity["tcbLevels"].as_array_mut() {
                        for level in levels {
                            level["tcbStatus"] = json!("Revoked");
                        }
                    }
                    let new_qe_identity = serde_json::to_string(&qe_identity)?;

                    let key_path = &format!("{}/tcb_signing.pkcs8.key", CERT_DIR);
                    let key_pair = load_private_key(key_path)?;
                    let qe_signature = sign_data(&key_pair, new_qe_identity.as_bytes())?;

                    collateral["qe_identity"] = json!(new_qe_identity);
                    collateral["qe_identity_signature"] = json!(hex::encode(qe_signature));
                }
            }
            Ok(())
        })),
    });

    // Category 13: PCK certificate chain in collateral (cert_type 3 support)
    println!("\nCategory 13: PCK certificate chain in collateral");

    samples.push(TestSample {
        name: "cert_type_5_with_pck_chain".to_string(),
        description: "cert_type 5 quote with pck_certificate_chain in collateral".to_string(),
        should_succeed: true,
        expected_error: None,
        expected_status: None,
        quote_generator: Box::new(|| generate_base_quote(3, 2, false)),
        collateral_modifier: Some(Box::new(|collateral| {
            // Add pck_certificate_chain to collateral
            let pck_cert = fs::read_to_string(format!("{}/pck.pem", CERT_DIR))?;
            let root_cert = fs::read_to_string(format!("{}/root_ca.pem", CERT_DIR))?;
            let pck_chain = format!("{}{}", pck_cert, root_cert);
            collateral["pck_certificate_chain"] = json!(pck_chain);
            Ok(())
        })),
    });

    samples.push(TestSample {
        name: "cert_type_3_with_pck_chain".to_string(),
        description: "cert_type 3 (encrypted PPID) quote with pck_certificate_chain in collateral - offline verification support".to_string(),
        should_succeed: true,  // Should succeed: collateral provides PCK cert for offline verification
        expected_error: None,
        expected_status: None,
        quote_generator: Box::new(generate_cert_type_3_quote),
        collateral_modifier: Some(Box::new(|collateral| {
            // Add pck_certificate_chain to collateral (required for cert_type 3 offline verification)
            let pck_cert = fs::read_to_string(format!("{}/pck.pem", CERT_DIR))?;
            let root_cert = fs::read_to_string(format!("{}/root_ca.pem", CERT_DIR))?;
            let pck_chain = format!("{}{}", pck_cert, root_cert);
            collateral["pck_certificate_chain"] = json!(pck_chain);
            Ok(())
        })),
    });

    samples.push(TestSample {
        name: "cert_type_3_without_pck_chain".to_string(),
        description: "cert_type 3 quote without pck_certificate_chain (should fail)".to_string(),
        should_succeed: false,
        expected_error: Some("Unsupported DCAP PCK cert format".to_string()),
        expected_status: None,
        quote_generator: Box::new(generate_cert_type_3_quote),
        collateral_modifier: None, // No pck_certificate_chain
    });

    // Category: Certificate chain errors - CA used as end entity
    println!("\nCategory: CA certificate used as end entity");
    samples.push(TestSample {
        name: "ca_used_as_end_entity_tcb".to_string(),
        description: "TCB Info chain uses CA cert as signing cert (CaUsedAsEndEntity)".to_string(),
        should_succeed: false,
        expected_error: Some("CaUsedAsEndEntity".to_string()),
        expected_status: None,
        quote_generator: Box::new(|| generate_base_quote(3, 2, false)),
        collateral_modifier: Some(Box::new(|collateral| {
            // Use the CA-only chain which has CA:TRUE as the first cert
            let ca_only_chain = fs::read_to_string(format!("{}/tcb_chain_ca_only.pem", CERT_DIR))?;
            collateral["tcb_info_issuer_chain"] = json!(ca_only_chain.clone());

            // Re-sign TCB info with the CA key so signature verification passes
            // but certificate chain verification catches the CA:TRUE issue
            let ca_key_path = &format!("{}/tcb_signing_ca.pkcs8.key", CERT_DIR);
            let ca_key_pair = load_private_key(ca_key_path)?;
            let tcb_info_str = collateral["tcb_info"].as_str().unwrap();
            let tcb_signature = sign_data(&ca_key_pair, tcb_info_str.as_bytes())?;
            collateral["tcb_info_signature"] = json!(hex::encode(tcb_signature));

            // Also update QE identity chain and signature since they're verified with the same chain
            collateral["qe_identity_issuer_chain"] = json!(ca_only_chain);
            let qe_identity_str = collateral["qe_identity"].as_str().unwrap();
            let qe_signature = sign_data(&ca_key_pair, qe_identity_str.as_bytes())?;
            collateral["qe_identity_signature"] = json!(hex::encode(qe_signature));
            Ok(())
        })),
    });

    samples.push(TestSample {
        name: "ca_used_as_end_entity_qe".to_string(),
        description: "QE Identity chain uses CA cert as signing cert (CaUsedAsEndEntity)"
            .to_string(),
        should_succeed: false,
        expected_error: Some("CaUsedAsEndEntity".to_string()),
        expected_status: None,
        quote_generator: Box::new(|| generate_base_quote(3, 2, false)),
        collateral_modifier: Some(Box::new(|collateral| {
            // Use the CA-only chain for QE Identity which has CA:TRUE as the first cert
            let ca_only_chain = fs::read_to_string(format!("{}/tcb_chain_ca_only.pem", CERT_DIR))?;
            collateral["qe_identity_issuer_chain"] = json!(ca_only_chain);

            // Re-sign QE identity with the CA key so signature verification passes
            // but certificate chain verification catches the CA:TRUE issue
            let ca_key_path = &format!("{}/tcb_signing_ca.pkcs8.key", CERT_DIR);
            let ca_key_pair = load_private_key(ca_key_path)?;
            let qe_identity_str = collateral["qe_identity"].as_str().unwrap();
            let qe_signature = sign_data(&ca_key_pair, qe_identity_str.as_bytes())?;
            collateral["qe_identity_signature"] = json!(hex::encode(qe_signature));
            Ok(())
        })),
    });

    // Category 14: Inputs every implementation must treat alike
    println!("\nCategory 14: Cross-implementation consistency");
    samples.push(TestSample {
        name: "qe_auth_data_too_long".to_string(),
        description: "QE auth data longer than 32 bytes".to_string(),
        should_succeed: false,
        expected_error: Some("Invalid QE auth data length".to_string()),
        expected_status: None,
        quote_generator: Box::new(|| {
            // The QE report hash still covers the first 32 bytes, so a verifier
            // that truncates the auth data would accept this quote.
            let mut quote = Quote::parse(&generate_base_quote(3, 2, false)?)?;
            if let AuthData::V3(auth_data) = &mut quote.auth_data {
                auth_data.qe_auth_data = Data::<u16>::new(vec![0u8; 40]);
            }
            Ok(quote.encode())
        }),
        collateral_modifier: None,
    });

    samples.push(TestSample {
        name: "unknown_qe_vendor_id".to_string(),
        description: "Quote header with a non-Intel QE vendor ID".to_string(),
        should_succeed: false,
        expected_error: Some("Unknown QE vendor ID".to_string()),
        expected_status: None,
        quote_generator: Box::new(|| {
            let mut header = create_sgx_header(3, 2, 0);
            header.qe_vendor_id[0] ^= 1;
            generate_base_quote_with_header(header, false)
        }),
        collateral_modifier: None,
    });

    samples.push(TestSample {
        name: "tcb_levels_unsorted".to_string(),
        description: "TCB levels listed lowest first are matched highest first".to_string(),
        should_succeed: true,
        expected_error: None,
        expected_status: Some("OutOfDate"),
        quote_generator: Box::new(|| generate_base_quote(3, 2, false)),
        collateral_modifier: Some(Box::new(|collateral| {
            resign_collateral_json(collateral, "tcb_info", |tcb| {
                let level = |svns: &[u8], pcesvn: u16, status: &str| {
                    json!({
                        "tcb": { "sgxtcbcomponents": make_tcb_components(svns), "pcesvn": pcesvn },
                        "tcbDate": "2024-01-01T00:00:00Z",
                        "tcbStatus": status,
                    })
                };
                // The PCK certificate carries CPUSVN 11,11,2,2,255,1 and PCESVN 13.
                tcb["tcbLevels"] = json!([
                    level(&[], 0, "UpToDate"),
                    level(&[11, 11, 2, 2, 255, 1], 13, "OutOfDate"),
                ]);
            })
        })),
    });

    for (field, name, error) in [
        (
            "tcb_info",
            "tcb_next_update_not_rfc3339",
            "Failed to parse TCB Info next update",
        ),
        (
            "qe_identity",
            "qe_identity_next_update_not_rfc3339",
            "Failed to parse QE Identity next update",
        ),
    ] {
        samples.push(TestSample {
            name: name.to_string(),
            description: format!("{field} nextUpdate is not an RFC 3339 date-time"),
            should_succeed: false,
            expected_error: Some(error.to_string()),
            expected_status: None,
            quote_generator: Box::new(|| generate_base_quote(3, 2, false)),
            collateral_modifier: Some(Box::new(move |collateral| {
                resign_collateral_json(collateral, field, |value| {
                    value["nextUpdate"] = json!("2099-12-31");
                })
            })),
        });
    }

    // Write all samples
    println!("\n=== Writing samples to disk ===\n");
    let total = samples.len();
    for sample in samples {
        write_sample(&sample)?;
    }

    println!("\n=== Generation Complete ===");
    println!("Total samples generated: {}", total);
    println!("Location: {}", SAMPLES_DIR);

    // Generate summary
    let summary = json!({
        "total_samples": total,
        "generated_at": chrono::Utc::now().to_rfc3339(),
        "categories": [
            "Valid quotes (SGX + TDX)",
            "Debug mode",
            "Decode errors",
            "Version errors",
            "Key type errors",
            "TCB errors",
            "Certificate chain errors",
            "Signature errors",
            "FMSPC errors",
            "QE report errors",
            "QE Identity errors",
            "Unknown TCB status",
            "PCK certificate chain in collateral (cert_type 3 support)"
        ]
    });

    fs::write(
        Path::new(SAMPLES_DIR).join("summary.json"),
        serde_json::to_string_pretty(&summary)?,
    )?;

    println!("\nSummary saved to: {}/summary.json", SAMPLES_DIR);

    Ok(())
}
