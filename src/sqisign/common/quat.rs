//! Quaternion-algebra types (reference `quaternion/ref/include/quaternion.h`).

#![allow(dead_code)]

use super::ibz::Ibz;

#[derive(Clone, Copy, Debug)]
pub(crate) struct IbzMat2x2 {
    pub(crate) m: [[Ibz; 2]; 2],
}

#[derive(Clone, Copy, Debug)]
pub(crate) struct IbzMat4x4 {
    pub(crate) m: [[Ibz; 4]; 4],
}

/// A lattice: the columns of `basis / denom`.
#[derive(Clone, Copy, Debug)]
pub(crate) struct QuatLattice {
    pub(crate) denom: Ibz,
    pub(crate) basis: IbzMat4x4,
}
