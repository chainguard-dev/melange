//! Depends on rustls, and so on AWS-LC, without using either.

fn main() {
    println!("{}", std::env::args().count());
}
