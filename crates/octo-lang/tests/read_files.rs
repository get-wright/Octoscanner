use octo_lang::read_regular_file;

#[test]
fn the_limit_is_the_largest_size_that_is_read() {
    let path = std::env::temp_dir().join(format!("octo_read_files_{}", std::process::id()));
    std::fs::write(&path, "text").unwrap();
    for max_bytes in [4, 5, u64::MAX] {
        assert_eq!(read_regular_file(&path, max_bytes).unwrap(), b"text");
    }
    assert!(read_regular_file(&path, 3).is_err());
    std::fs::remove_file(&path).unwrap();
}
