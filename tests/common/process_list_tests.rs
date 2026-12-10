use super::{Entry, children};

fn listed(pid: u32, parent: u32, created: u64) -> Entry {
    Entry {
        pid,
        parent,
        created,
        exe: format!("{pid}.exe"),
    }
}

#[test]
fn the_children_of_a_held_process_are_the_listed_processes_that_name_it_and_were_created_after_it() {
    let list = [
        listed(200, 100, 1_001),
        // Names an earlier process that had the id, as csrss.exe names the smss.exe that started it and exited.
        listed(201, 100, 999),
        listed(202, 100, 1_000),
        listed(203, 101, 1_002),
        // A grandchild, found under 200 and not here.
        listed(204, 200, 1_002),
    ];
    let found: Vec<u32> = children(&list, 100, 1_000).map(|entry| entry.pid).collect();
    assert_eq!(found, [200]);
}
