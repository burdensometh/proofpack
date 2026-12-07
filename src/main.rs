use proofpack::format::{decode_proof, encode_proof, FormatVersion, ObjectId, DEFAULT_CHUNK_SIZE};
use proofpack::proof::{merge_adjacent, verify_range_proof};
use proofpack::service::{AuditSummary, ObjectSummary, RangeSummary};
use proofpack::store::PublishFault;
use proofpack::{Engine, Error, Repository, Result};
use std::env;
use std::fs;
use std::path::PathBuf;

fn main() {
    if let Err(error) = run(env::args().skip(1).collect()) {
        eprintln!("proofpack: {error}");
        std::process::exit(1);
    }
}

fn run(args: Vec<String>) -> Result<()> {
    let Some(command) = args.first().map(String::as_str) else {
        return usage();
    };
    match command {
        "init" => command_init(&args[1..]),
        "publish" => command_publish(&args[1..]),
        "publish-stream" | "stream-publish" | "stream" => command_publish_stream(&args[1..]),
        "range" => command_range(&args[1..]),
        "verify" => command_verify(&args[1..]),
        "merge" => command_merge(&args[1..]),
        "audit" => command_audit(&args[1..]),
        "list" => command_list(&args[1..]),
        "demo" => command_demo(&args[1..]),
        "help" | "--help" | "-h" => usage(),
        other => Err(Error::invalid(format!("unknown command {other:?}"))),
    }
}

fn command_init(args: &[String]) -> Result<()> {
    if args.len() != 1 {
        return Err(Error::invalid("usage: proofpack init REPOSITORY"));
    }
    let repository = Repository::create(&args[0])?;
    println!(
        "repository={} status=ready",
        repository.layout().root().display()
    );
    Ok(())
}

fn command_publish(args: &[String]) -> Result<()> {
    if !(2..=5).contains(&args.len()) {
        return Err(Error::invalid(
            "usage: proofpack publish REPOSITORY FILE [CHUNK_SIZE] [v1|v2] [REQUEST_ID]",
        ));
    }
    let repository = Repository::open(&args[0])?;
    let input = fs::read(&args[1]).map_err(|source| Error::io(&args[1], source))?;
    let chunk_size = if let Some(value) = args.get(2) {
        parse(value, "chunk size")?
    } else {
        64 * 1024
    };
    let version = match args.get(3).map(String::as_str).unwrap_or("v2") {
        "v1" | "1" => FormatVersion::V1,
        "v2" | "2" => FormatVersion::V2,
        value => return Err(Error::invalid(format!("unknown format version {value:?}"))),
    };
    let request_id = args
        .get(4)
        .cloned()
        .unwrap_or_else(|| default_request_id(&args[1], &input));
    let receipt =
        Engine::new(repository).publish_bytes(&request_id, &input, chunk_size, version)?;
    println!(
        "request_id={} {}",
        receipt.request_id,
        ObjectSummary::from(&receipt).render()
    );
    Ok(())
}

fn command_publish_stream(args: &[String]) -> Result<()> {
    let mut positionals: Vec<&str> = Vec::new();
    let mut fault = PublishFault::None;
    let mut arguments = args.iter();
    while let Some(argument) = arguments.next() {
        if let Some(spec) = argument.strip_prefix("--fault=") {
            fault = parse_fault_spec(spec)?;
        } else if argument == "--fault" {
            let spec = arguments
                .next()
                .ok_or_else(|| Error::invalid("--fault requires a spec value"))?;
            fault = parse_fault_spec(spec)?;
        } else {
            positionals.push(argument.as_str());
        }
    }
    if !(1..=5).contains(&positionals.len()) {
        return Err(Error::invalid(
            "usage: proofpack publish-stream REPOSITORY FILE|- [CHUNK_SIZE] [v1|v2] [REQUEST_ID] \
             [--fault after-chunk=N|before-manifest-rename]",
        ));
    }
    let repository = Repository::open(positionals[0])?;
    let source = positionals[1];
    let chunk_size = if let Some(value) = positionals.get(2) {
        parse(value, "chunk size")?
    } else {
        DEFAULT_CHUNK_SIZE
    };
    let version = match positionals.get(3).copied().unwrap_or("v2") {
        "v1" | "1" => FormatVersion::V1,
        "v2" | "2" => FormatVersion::V2,
        value => return Err(Error::invalid(format!("unknown format version {value:?}"))),
    };
    let request_id = match positionals.get(4) {
        Some(request_id) => (*request_id).to_owned(),
        None if source == "-" => "publish-stream-stdin".to_owned(),
        None => {
            let name = std::path::Path::new(source)
                .file_name()
                .and_then(|name| name.to_str())
                .unwrap_or("object");
            format!("publish-stream-{name}")
        }
    };

    // Stream the source in fixed blocks instead of reading the whole file into
    // memory.  `-` selects standard input, which is the canonical
    // non-rewindable stream.
    let receipt = if source == "-" {
        let stdin = std::io::stdin();
        Engine::new(repository).publish_stream_with_fault(
            &request_id,
            stdin.lock(),
            chunk_size,
            version,
            fault,
        )?
    } else {
        let file =
            fs::File::open(source).map_err(|source_error| Error::io(source, source_error))?;
        Engine::new(repository).publish_stream_with_fault(
            &request_id,
            file,
            chunk_size,
            version,
            fault,
        )?
    };
    println!(
        "request_id={} {}",
        receipt.request_id,
        ObjectSummary::from(&receipt).render()
    );
    Ok(())
}

fn parse_fault_spec(spec: &str) -> Result<PublishFault> {
    match spec {
        "none" => Ok(PublishFault::None),
        "before-manifest-rename" => Ok(PublishFault::BeforeManifestRename),
        other => {
            if let Some(boundary) = other.strip_prefix("after-chunk=") {
                let boundary: usize = boundary
                    .parse()
                    .map_err(|_| Error::invalid(format!("invalid fault boundary {boundary:?}")))?;
                if boundary == 0 {
                    return Err(Error::invalid("fault boundary must be at least 1"));
                }
                Ok(PublishFault::AfterChunk(boundary))
            } else {
                Err(Error::invalid(format!("unknown fault spec {other:?}")))
            }
        }
    }
}

fn command_range(args: &[String]) -> Result<()> {
    if args.len() != 6 {
        return Err(Error::invalid(
            "usage: proofpack range REPOSITORY OBJECT_ID OFFSET LENGTH DATA_OUT PROOF_OUT",
        ));
    }
    let repository = Repository::open(&args[0])?;
    let object: ObjectId = args[1].parse()?;
    let offset = parse(&args[2], "offset")?;
    let length = parse(&args[3], "length")?;
    let response = Engine::new(repository).read_range(object, offset, length)?;
    response.verify()?;
    fs::write(&args[4], &response.bytes).map_err(|source| Error::io(&args[4], source))?;
    let encoded = encode_proof(&response.proof)?;
    fs::write(&args[5], encoded).map_err(|source| Error::io(&args[5], source))?;
    println!(
        "{} data={} proof={}",
        RangeSummary::from(&response).render(),
        args[4],
        args[5]
    );
    Ok(())
}

fn command_verify(args: &[String]) -> Result<()> {
    if !(1..=2).contains(&args.len()) {
        return Err(Error::invalid(
            "usage: proofpack verify PROOF_FILE [DATA_OUT]",
        ));
    }
    let bytes = fs::read(&args[0]).map_err(|source| Error::io(&args[0], source))?;
    let proof = decode_proof(&bytes)?;
    let verified = verify_range_proof(&proof)?;
    if let Some(path) = args.get(1) {
        fs::write(path, &verified.bytes).map_err(|source| Error::io(path, source))?;
    }
    println!(
        "object={} verified=true range=[{},{}) bytes={} chunks=[{},{})",
        verified.object,
        verified.offset,
        verified.offset + verified.bytes.len() as u64,
        verified.bytes.len(),
        verified.covered_chunks.start,
        verified.covered_chunks.end
    );
    Ok(())
}

fn command_merge(args: &[String]) -> Result<()> {
    if args.len() != 3 {
        return Err(Error::invalid(
            "usage: proofpack merge LEFT_PROOF RIGHT_PROOF OUTPUT_PROOF",
        ));
    }
    let left_bytes = fs::read(&args[0]).map_err(|source| Error::io(&args[0], source))?;
    let right_bytes = fs::read(&args[1]).map_err(|source| Error::io(&args[1], source))?;
    let left = decode_proof(&left_bytes)?;
    let right = decode_proof(&right_bytes)?;
    let merged = merge_adjacent(&left, &right)?;
    fs::write(&args[2], encode_proof(&merged)?).map_err(|source| Error::io(&args[2], source))?;
    println!(
        "object={} merged=true range=[{},{}) chunks={} witnesses={} output={}",
        merged.object_id(),
        merged.request_offset,
        merged.request_end().unwrap(),
        merged.chunks.len(),
        merged.witnesses.len(),
        args[2]
    );
    Ok(())
}

fn command_audit(args: &[String]) -> Result<()> {
    if args.len() != 3 {
        return Err(Error::invalid(
            "usage: proofpack audit PRIMARY_REPOSITORY MIRROR_REPOSITORY OBJECT_ID",
        ));
    }
    let primary = Repository::open(&args[0])?;
    let mirror = Repository::open(&args[1])?;
    let object: ObjectId = args[2].parse()?;
    let report = Engine::new(primary).audit_mirror(object, &mirror)?;
    println!("{}", AuditSummary::from(&report).render());
    for issue in &report.issues {
        println!(
            "issue={:?} chunk={} detail={}",
            issue.kind,
            issue
                .chunk_index
                .map(|value| value.to_string())
                .unwrap_or_else(|| "none".into()),
            issue.detail
        );
    }
    if report.is_healthy() {
        Ok(())
    } else {
        Err(Error::new(
            proofpack::ErrorKind::RootMismatch,
            "mirror audit found differences",
        ))
    }
}

fn command_list(args: &[String]) -> Result<()> {
    if args.len() != 1 {
        return Err(Error::invalid("usage: proofpack list REPOSITORY"));
    }
    let repository = Repository::open(&args[0])?;
    for object in repository.list_objects()? {
        let manifest = repository.load_manifest(object)?;
        println!(
            "object={} bytes={} chunks={} version={}",
            object,
            manifest.object_len,
            manifest.chunk_count(),
            manifest.version
        );
    }
    Ok(())
}

fn command_demo(args: &[String]) -> Result<()> {
    if args.len() != 1 {
        return Err(Error::invalid("usage: proofpack demo DIRECTORY"));
    }
    let root = PathBuf::from(&args[0]);
    let primary_path = root.join("primary");
    let mirror_path = root.join("mirror");
    let primary = Repository::create(&primary_path)?;
    let mirror = Repository::create(&mirror_path)?;
    let mut data = Vec::new();
    for index in 0..1800u32 {
        data.extend_from_slice(
            format!(
                "record-{index:04}:{}\n",
                "abcdef".repeat((index as usize % 7) + 1)
            )
            .as_bytes(),
        );
    }
    let primary_receipt = Engine::new(primary.clone()).publish_bytes(
        "demo-primary",
        &data,
        1024,
        FormatVersion::V2,
    )?;
    let mirror_receipt =
        Engine::new(mirror.clone()).publish_bytes("demo-mirror", &data, 1024, FormatVersion::V2)?;
    if primary_receipt.object != mirror_receipt.object {
        return Err(Error::invalid(
            "deterministic publication produced different identities",
        ));
    }
    let engine = Engine::new(primary);
    let first = engine.read_range(primary_receipt.object, 997, 80)?;
    let second = engine.read_range(primary_receipt.object, 1077, 1300)?;
    let merged = merge_adjacent(&first.proof, &second.proof)?;
    let merged_path = root.join("merged.proof");
    fs::write(&merged_path, encode_proof(&merged)?)
        .map_err(|source| Error::io(&merged_path, source))?;
    let report = engine.audit_mirror(primary_receipt.object, &mirror)?;
    println!("{}", ObjectSummary::from(&primary_receipt).render());
    println!("{}", RangeSummary::from(&first).render());
    println!(
        "merged_range=[{},{}) merged_witnesses={} proof={}",
        merged.request_offset,
        merged.request_end().unwrap(),
        merged.witnesses.len(),
        merged_path.display()
    );
    println!("{}", AuditSummary::from(&report).render());
    Ok(())
}

fn parse<T: std::str::FromStr>(value: &str, label: &str) -> Result<T> {
    value
        .parse()
        .map_err(|_| Error::invalid(format!("{label} is invalid: {value:?}")))
}

fn default_request_id(path: &str, bytes: &[u8]) -> String {
    let name = std::path::Path::new(path)
        .file_name()
        .and_then(|name| name.to_str())
        .unwrap_or("object");
    let digest = proofpack::Digest::hash(bytes).to_hex();
    format!("publish-{name}-{}", &digest[..16])
}

fn usage<T>() -> Result<T> {
    Err(Error::invalid(
        "commands: init, publish, publish-stream, range, verify, merge, audit, list, demo; run `proofpack help` for this summary",
    ))
}
