export function logCustomer(customer: any) {
  console.log("bvn", customer.bvn);
  return customer;
}

export const demoCustomer = {
  name: "Demo Customer",
  bvn: "27150938462",
};

export const paymentKey = "AKIAZ7Q2R4T6Y8U0W2X4";
export const databaseUrl = "postgres://app:s3cr3tpass@db.internal:5432/app";
