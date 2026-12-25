//! Test stand-in for a terminal program that follows its window's size: prints `size <cols>x<rows>.` when it starts
//! and each time the size has changed, until its console closes. Only Windows has console input records.

#[cfg(windows)]
fn main() {
    use std::io::Write;
    use windows::Win32::System::Console::{
        CONSOLE_SCREEN_BUFFER_INFO, ENABLE_WINDOW_INPUT, GetConsoleScreenBufferInfo, GetStdHandle, INPUT_RECORD,
        ReadConsoleInputW, STD_INPUT_HANDLE, STD_OUTPUT_HANDLE, SetConsoleMode,
    };

    // SAFETY: no pointers; this process's own console.
    let (input, output) = unsafe {
        (
            GetStdHandle(STD_INPUT_HANDLE).unwrap(),
            GetStdHandle(STD_OUTPUT_HANDLE).unwrap(),
        )
    };
    // Before the size is read, so that a change after the reading is an event.
    // SAFETY: no pointers.
    unsafe { SetConsoleMode(input, ENABLE_WINDOW_INPUT) }.unwrap();
    let mut shown = None;
    loop {
        let mut info = CONSOLE_SCREEN_BUFFER_INFO::default();
        // SAFETY: a valid out-pointer.
        unsafe { GetConsoleScreenBufferInfo(output, &mut info) }.unwrap();
        let window = info.srWindow;
        let size = (window.Right - window.Left + 1, window.Bottom - window.Top + 1);
        if shown != Some(size) {
            println!("size {}x{}.", size.0, size.1);
            std::io::stdout().flush().unwrap();
            shown = Some(size);
        }
        let mut records = [INPUT_RECORD::default(); 16];
        let mut read = 0;
        // SAFETY: a buffer of the length the slice carries and a valid out-pointer.
        unsafe { ReadConsoleInputW(input, &mut records, &mut read) }.unwrap();
    }
}

#[cfg(not(windows))]
fn main() {
    std::process::exit(2)
}
