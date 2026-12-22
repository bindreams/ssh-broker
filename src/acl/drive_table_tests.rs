use super::{for_each_drive, utf16};

#[test]
fn a_drive_that_fails_does_not_keep_the_others_from_being_read_and_is_named_with_its_reason() {
    let names = ["P:", "X:", "Q:", "Y:"].map(utf16);
    let mut asked = Vec::new();
    let error = for_each_drive(&names, |name| {
        let name = String::from_utf16_lossy(name);
        asked.push(name.clone());
        anyhow::ensure!(name != "P:" && name != "Q:", "refused {name}");
        Ok(())
    })
    .unwrap_err();
    assert_eq!(asked, ["P:", "X:", "Q:", "Y:"]);
    assert_eq!(
        format!("{error:#}"),
        "let the user read a drive: P: (refused P:), Q: (refused Q:)"
    );
}

#[test]
fn drives_that_can_all_be_read_are_no_error() {
    for_each_drive(&[utf16("X:")], |_| Ok(())).unwrap();
    for_each_drive(&[], |_| panic!("there is no drive")).unwrap();
}
