use std::cmp::Ordering;
use std::fmt;
use std::str::FromStr;

const BASE: u64 = 1_000_000_000;

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct BigInt {
    sign: i8,
    limbs: Vec<u32>, // little-endian base 10^9
}

impl BigInt {
    pub fn zero() -> Self {
        Self {
            sign: 0,
            limbs: Vec::new(),
        }
    }

    pub fn from_i64(val: i64) -> Self {
        if val == 0 {
            return Self::zero();
        }
        let sign = if val < 0 { -1 } else { 1 };
        let mag = val.unsigned_abs();
        let mut res = Self::from_u64(mag);
        res.sign = sign;
        res
    }

    pub fn from_u64(mut val: u64) -> Self {
        if val == 0 {
            return Self::zero();
        }
        let mut limbs = Vec::new();
        while val > 0 {
            limbs.push((val % BASE) as u32);
            val /= BASE;
        }
        Self { sign: 1, limbs }
    }

    pub fn int64_min() -> Self {
        Self::from_i64(i64::MIN)
    }

    pub fn int64_max() -> Self {
        Self::from_i64(i64::MAX)
    }

    pub fn uint64_max() -> Self {
        Self::from_u64(u64::MAX)
    }

    pub fn is_zero(&self) -> bool {
        self.sign == 0
    }

    pub fn is_negative(&self) -> bool {
        self.sign < 0
    }

    pub fn neg(&self) -> Self {
        if self.sign == 0 {
            Self::zero()
        } else {
            Self {
                sign: -self.sign,
                limbs: self.limbs.clone(),
            }
        }
    }

    pub fn abs(&self) -> Self {
        if self.sign == 0 {
            Self::zero()
        } else {
            Self {
                sign: 1,
                limbs: self.limbs.clone(),
            }
        }
    }

    fn normalize(&mut self) {
        while self.limbs.last() == Some(&0) {
            self.limbs.pop();
        }
        if self.limbs.is_empty() {
            self.sign = 0;
        }
    }

    fn cmp_abs(a: &[u32], b: &[u32]) -> Ordering {
        if a.len() != b.len() {
            return a.len().cmp(&b.len());
        }
        for i in (0..a.len()).rev() {
            if a[i] != b[i] {
                return a[i].cmp(&b[i]);
            }
        }
        Ordering::Equal
    }

    fn add_abs(a: &[u32], b: &[u32]) -> Vec<u32> {
        let max_len = a.len().max(b.len());
        let mut out = Vec::with_capacity(max_len + 1);
        let mut carry: u64 = 0;
        for i in 0..max_len {
            let av = u64::from(a.get(i).copied().unwrap_or(0));
            let bv = u64::from(b.get(i).copied().unwrap_or(0));
            let sum = av + bv + carry;
            out.push((sum % BASE) as u32);
            carry = sum / BASE;
        }
        if carry > 0 {
            out.push(carry as u32);
        }
        out
    }

    fn sub_abs(a: &[u32], b: &[u32]) -> Vec<u32> {
        let mut out = Vec::with_capacity(a.len());
        let mut borrow: i64 = 0;
        for (i, &av_u32) in a.iter().enumerate() {
            let av = i64::from(av_u32);
            let bv = i64::from(b.get(i).copied().unwrap_or(0));
            let mut diff = av - bv - borrow;
            if diff < 0 {
                diff += BASE as i64;
                borrow = 1;
            } else {
                borrow = 0;
            }
            out.push(diff as u32);
        }
        while out.last() == Some(&0) {
            out.pop();
        }
        out
    }

    pub fn add(&self, other: &Self) -> Self {
        if self.sign == 0 {
            return other.clone();
        }
        if other.sign == 0 {
            return self.clone();
        }
        if self.sign == other.sign {
            return Self {
                sign: self.sign,
                limbs: Self::add_abs(&self.limbs, &other.limbs),
            };
        }
        match Self::cmp_abs(&self.limbs, &other.limbs) {
            Ordering::Equal => Self::zero(),
            Ordering::Greater => Self {
                sign: self.sign,
                limbs: Self::sub_abs(&self.limbs, &other.limbs),
            },
            Ordering::Less => Self {
                sign: other.sign,
                limbs: Self::sub_abs(&other.limbs, &self.limbs),
            },
        }
    }

    pub fn sub(&self, other: &Self) -> Self {
        self.add(&other.neg())
    }

    pub fn mul(&self, other: &Self) -> Self {
        if self.sign == 0 || other.sign == 0 {
            return Self::zero();
        }
        let mut out = vec![0u32; self.limbs.len() + other.limbs.len()];
        for (i, &av) in self.limbs.iter().enumerate() {
            let mut carry: u64 = 0;
            for (j, &bv) in other.limbs.iter().enumerate() {
                let cur = u64::from(out[i + j]) + u64::from(av) * u64::from(bv) + carry;
                out[i + j] = (cur % BASE) as u32;
                carry = cur / BASE;
            }
            if carry > 0 {
                out[i + other.limbs.len()] += carry as u32;
            }
        }
        let mut res = Self {
            sign: self.sign * other.sign,
            limbs: out,
        };
        res.normalize();
        res
    }

    fn mul_small_abs(a: &[u32], factor: u32) -> Vec<u32> {
        if factor == 0 || a.is_empty() {
            return Vec::new();
        }
        let mut out = Vec::with_capacity(a.len() + 1);
        let mut carry: u64 = 0;
        let f = u64::from(factor);
        for &av in a {
            let prod = u64::from(av) * f + carry;
            out.push((prod % BASE) as u32);
            carry = prod / BASE;
        }
        if carry > 0 {
            out.push(carry as u32);
        }
        out
    }

    fn div_mod_abs(a: &[u32], b: &[u32]) -> (BigInt, BigInt) {
        if a.is_empty() {
            return (Self::zero(), Self::zero());
        }
        if Self::cmp_abs(a, b) == Ordering::Less {
            return (
                Self::zero(),
                Self {
                    sign: 1,
                    limbs: a.to_vec(),
                },
            );
        }
        let mut q_limbs = vec![0u32; a.len()];
        let mut rem: Vec<u32> = Vec::new();
        for i in (0..a.len()).rev() {
            if !rem.is_empty() || a[i] != 0 {
                rem.insert(0, a[i]);
            }
            let mut lo: u32 = 0;
            let mut hi: u32 = (BASE as u32) - 1;
            let mut best: u32 = 0;
            while lo <= hi {
                let mid = lo + (hi - lo) / 2;
                let prod = Self::mul_small_abs(b, mid);
                if Self::cmp_abs(&prod, &rem) != Ordering::Greater {
                    best = mid;
                    lo = mid + 1;
                } else if mid == 0 {
                    break;
                } else {
                    hi = mid - 1;
                }
            }
            q_limbs[i] = best;
            if best > 0 {
                let prod = Self::mul_small_abs(b, best);
                rem = Self::sub_abs(&rem, &prod);
            }
        }
        let mut q = Self {
            sign: 1,
            limbs: q_limbs,
        };
        q.normalize();
        let mut r = Self {
            sign: 1,
            limbs: rem,
        };
        r.normalize();
        (q, r)
    }

    pub fn div_mod_floor(&self, other: &Self) -> Option<(Self, Self)> {
        if other.is_zero() {
            return None;
        }
        if self.is_zero() {
            return Some((Self::zero(), Self::zero()));
        }
        let (q_abs, r_abs) = Self::div_mod_abs(&self.limbs, &other.limbs);
        let q = if self.sign == other.sign {
            q_abs
        } else if r_abs.is_zero() {
            q_abs.neg()
        } else {
            q_abs.add(&Self::from_i64(1)).neg()
        };
        let r = self.sub(&q.mul(other));
        Some((q, r))
    }

    pub fn to_usize_clamped(&self) -> Option<usize> {
        if self.sign < 0 {
            return None;
        }
        if self.sign == 0 {
            return Some(0);
        }
        let mut acc: usize = 0;
        for &limb in self.limbs.iter().rev() {
            acc = acc.checked_mul(BASE as usize)?;
            acc = acc.checked_add(limb as usize)?;
        }
        Some(acc)
    }
}

impl Ord for BigInt {
    fn cmp(&self, other: &Self) -> Ordering {
        if self.sign != other.sign {
            return self.sign.cmp(&other.sign);
        }
        match self.sign {
            0 => Ordering::Equal,
            1 => Self::cmp_abs(&self.limbs, &other.limbs),
            _ => Self::cmp_abs(&other.limbs, &self.limbs),
        }
    }
}

impl PartialOrd for BigInt {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl fmt::Display for BigInt {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.sign == 0 {
            return write!(f, "0");
        }
        if self.sign < 0 {
            write!(f, "-")?;
        }
        let last = self.limbs.len() - 1;
        write!(f, "{}", self.limbs[last])?;
        for i in (0..last).rev() {
            write!(f, "{:09}", self.limbs[i])?;
        }
        Ok(())
    }
}

impl FromStr for BigInt {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let trimmed = s.trim();
        if trimmed.is_empty() {
            return Err("empty integer".to_string());
        }
        let (neg, digits) = if let Some(rest) = trimmed.strip_prefix('-') {
            (true, rest)
        } else if let Some(rest) = trimmed.strip_prefix('+') {
            (false, rest)
        } else {
            (false, trimmed)
        };
        if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
            return Err(format!("invalid integer: {trimmed}"));
        }
        let mut limbs = Vec::new();
        let mut end = digits.len();
        while end > 0 {
            let start = end.saturating_sub(9);
            let chunk = &digits[start..end];
            let val = chunk.parse::<u32>().map_err(|e| e.to_string())?;
            limbs.push(val);
            end = start;
        }
        let mut res = Self {
            sign: if neg { -1 } else { 1 },
            limbs,
        };
        res.normalize();
        Ok(res)
    }
}
