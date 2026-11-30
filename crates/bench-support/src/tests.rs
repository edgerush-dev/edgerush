use super::{LARGEST, classes, warmed};
use edgerush_memory::mimalloc::allocation;

#[test]
fn each_size_warmed_is_a_class_of_its_own() {
    let sizes: Vec<usize> = classes().collect();
    for size in &sizes {
        assert_eq!(
            allocation(*size, 1),
            *size as u64,
            "{size} bytes is the block of a class"
        );
    }
    assert!(
        sizes.windows(2).all(|pair| pair[0] < pair[1]),
        "no class is warmed twice: {sizes:?}"
    );
    assert_eq!(sizes.last(), Some(&LARGEST));
}

#[test]
fn every_class_up_to_the_largest_is_warmed() {
    let sizes: Vec<u64> = classes().map(|size| size as u64).collect();
    for bytes in 1..=LARGEST {
        let class = allocation(bytes, 1);
        assert!(
            sizes.contains(&class),
            "{bytes} bytes take a block of {class}, which is not warmed"
        );
    }
}

#[test]
fn it_hands_its_value_back() {
    assert_eq!(warmed(vec![1_u8, 2, 3]), [1, 2, 3]);
}
